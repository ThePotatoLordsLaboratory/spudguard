//! The opt-in, read-only report pages: the release and onboarding reading, the integration
//! inventory, the AI explanation and budget pane, the printable report, the notification backlog,
//! the readiness and recovery reading, the backup posture, the host exposure and posture pack, and
//! the case custody audit.
//!
//! **Off by default.** Each page is tied to the owner-private file it reads
//! ([`crate::api::Config`]; the standalone program's settings file names the same members, see
//! [`crate::server::Config::opt_in`]). With its file not configured, a page's address is an
//! ordinary 404, no page links to it and every other page is byte for byte as before. With it,
//! Today ends with one short list of links.
//!
//! Rules:
//! - GET and HEAD only, behind the same guard, limits and headers as every other page; any other
//!   method on a page that is on is answered 405. A query is refused.
//! - A page reads its own configured files and nothing else: no store, no clock but the wall
//!   clock, no network. It writes nothing and has no form or control. Its shell is every page's:
//!   on the live console that shell has the mode marker ([`crate::views::mode`]), which is read
//!   from the manager's health record; the report itself takes nothing from it. The printable
//!   report is a document of its own, with no shell and no marker.
//! - Fail closed and say so: a missing, unsafe or refused file is a fixed notice, never a blank or
//!   an inferred state. A file made long ago, or dated in the future, is said to be stale or
//!   unqualified: a recorded file is never shown as a live check.

use maud::{Markup, html};
use serde_json::Value;

use crate::ai_budget::Unavailable;
use crate::api::{Config, optional_private_read};
use crate::logic::Tone;
use crate::views::approval_helper::{self, Known, Standing};
use crate::views::{card, notice};
use crate::{
    action_readiness, ai_budget, backup_posture, compat, custody_audit, integration_inventory, notification_backlog,
    posture_pack, printable_export, recovery_checklist, release_onboarding, update_status,
};

/// A recorded file older than this is said to be stale.
pub const STALE_AFTER_SECONDS: u64 = 86_400;
/// Clock skew allowed before a file counts as dated in the future.
pub const FUTURE_SKEW_SECONDS: u64 = 300;
/// Complete page ceiling, checked after rendering; an over-long page is refused, never cut. It
/// holds the two largest panels a page draws together and the console's shell.
pub const MAX_PAGE_BYTES: usize = 640 * 1024;

const _: () = assert!(
    MAX_PAGE_BYTES
        >= compat::MAX_COMPAT_HTML_BYTES
            + crate::views::release_onboarding::MAX_RELEASE_ONBOARDING_HTML_BYTES
            + 64 * 1024
);

/// One opt-in page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptInPage {
    /// Release compatibility, change impact and onboarding.
    ReleaseImpact,
    /// The integrations the owner selected.
    Integrations,
    /// What the model lines did and used.
    AiBudget,
    /// The sanitized printable report (its own document and headers).
    PrintableReport,
    /// Where each notification stands, and whether a phone confirmed it.
    NotificationBacklog,
    /// Whether an action may be put to the owner, and whether an incident is over.
    Readiness,
    /// What the backups are shown to be, and who controls them.
    BackupPosture,
    /// A host's exposure and posture, against what the owner declared.
    Posture,
    /// Whether the stored cases are whole, which are incomplete, and what was not checked.
    Custody,
    /// Installed version, latest signed release, signing key pin, and opt-in auto-update status.
    Updates,
}

impl OptInPage {
    /// Every page, in the order Today links to them.
    pub const ALL: [OptInPage; 10] = [
        OptInPage::ReleaseImpact,
        OptInPage::Integrations,
        OptInPage::AiBudget,
        OptInPage::PrintableReport,
        OptInPage::NotificationBacklog,
        OptInPage::Readiness,
        OptInPage::BackupPosture,
        OptInPage::Posture,
        OptInPage::Custody,
        OptInPage::Updates,
    ];

    /// Its address.
    pub const fn path(self) -> &'static str {
        match self {
            OptInPage::ReleaseImpact => "/release-impact",
            OptInPage::Integrations => "/integrations",
            OptInPage::AiBudget => "/ai-budget",
            OptInPage::PrintableReport => printable_export::ROUTE,
            OptInPage::NotificationBacklog => "/notifications/backlog",
            OptInPage::Readiness => "/readiness",
            OptInPage::BackupPosture => "/backups/posture",
            OptInPage::Posture => "/posture",
            OptInPage::Custody => "/custody",
            OptInPage::Updates => "/updates",
        }
    }

    /// Its title.
    pub const fn title(self) -> &'static str {
        match self {
            OptInPage::ReleaseImpact => "Release and onboarding",
            OptInPage::Integrations => "Integrations",
            OptInPage::AiBudget => "AI budget",
            OptInPage::PrintableReport => "Printable report",
            OptInPage::NotificationBacklog => "Notification backlog",
            OptInPage::Readiness => "Readiness and recovery",
            OptInPage::BackupPosture => backup_posture::TITLE,
            OptInPage::Posture => posture_pack::TITLE,
            OptInPage::Custody => custody_audit::TITLE,
            OptInPage::Updates => update_status::TITLE,
        }
    }

    /// What it shows, in a sentence.
    pub const fn sentence(self) -> &'static str {
        match self {
            OptInPage::ReleaseImpact => {
                "What a release changes and what each machine still needs, from recorded receipts."
            }
            OptInPage::Integrations => "The sources you selected, their owners and what each may do.",
            OptInPage::AiBudget => "What the models were shown, what they used and what they cannot tell.",
            OptInPage::PrintableReport => "A sanitized document to print or save as PDF.",
            OptInPage::NotificationBacklog => "Where each notification stands, and whether a phone confirmed it.",
            OptInPage::Readiness => "Whether an action may be put to you, and whether an incident is over.",
            OptInPage::BackupPosture => {
                "What your backups are shown to be, and whether whoever takes a machine takes its backups too."
            }
            OptInPage::Posture => "Where a host differs from what you declared about it.",
            OptInPage::Custody => {
                "Whether your stored cases are whole, which are incomplete, and what was not checked."
            }
            OptInPage::Updates => {
                "Installed version, latest reported release, configured signing key, and auto-update policy."
            }
        }
    }

    /// Whether it is on: the file it reads is configured.
    pub fn enabled(self, config: &Config) -> bool {
        match self {
            OptInPage::ReleaseImpact => {
                config.release_compat_manifest.is_some() || config.release_onboarding_input.is_some()
            }
            OptInPage::Integrations => config.integration_inventory.is_some(),
            OptInPage::AiBudget => config.ai_budget_summary.is_some(),
            OptInPage::PrintableReport => config.printable_export_input.is_some(),
            OptInPage::NotificationBacklog => config.notification_backlog_input.is_some(),
            OptInPage::Readiness => {
                config.action_readiness_input.is_some() || config.recovery_checklist_input.is_some()
            }
            OptInPage::BackupPosture => config.backup_posture_input.is_some(),
            OptInPage::Posture => config.posture_pack_input.is_some(),
            OptInPage::Custody => config.case_custody_audit_input.is_some(),
            OptInPage::Updates => config.update_status_input.is_some(),
        }
    }

    /// The page at `path`, only when it is on.
    pub fn at(path: &str, config: &Config) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.path() == path && p.enabled(config))
    }

    /// The page's body, read at `now` (Unix seconds). `None` when the page is off, and for the
    /// printable report, which is a document of its own.
    pub fn body(self, config: &Config, now: f64) -> Option<Markup> {
        if !self.enabled(config) {
            return None;
        }
        match self {
            OptInPage::ReleaseImpact => Some(release_impact(config, now)),
            OptInPage::Integrations => {
                let read = optional_private_read(
                    config.integration_inventory.as_deref()?,
                    integration_inventory::MAX_INVENTORY_JSON_BYTES,
                );
                // Each entry's own observation is judged for age inside the panel.
                integration_inventory::render_member(Some(&integration_inventory::member(read, now)))
            }
            OptInPage::AiBudget => {
                let member = ai_budget::member(optional_private_read(
                    config.ai_budget_summary.as_deref()?,
                    ai_budget::MAX_AI_BUDGET_JSON_BYTES,
                ));
                Some(
                    html! { (age(&member, "summary", now)) @if let Some(m) = ai_budget::render_member(Some(&member)) { (m) } },
                )
            }
            OptInPage::PrintableReport => None,
            OptInPage::NotificationBacklog => Some(backlog(config.notification_backlog_input.as_deref()?, now)),
            OptInPage::Readiness => Some(readiness(config, now)),
            OptInPage::BackupPosture => Some(backups(config.backup_posture_input.as_deref()?, now)),
            OptInPage::Posture => Some(posture(config.posture_pack_input.as_deref()?, now)),
            OptInPage::Custody => Some(custody(config.case_custody_audit_input.as_deref()?)),
            OptInPage::Updates => Some(updates(config.update_status_input.as_deref()?, now)),
        }
    }
}

/// The links Today ends with: one for each page that is on; nothing at all (no byte) when none is.
pub fn links(config: &Config) -> Markup {
    let on: Vec<OptInPage> = OptInPage::ALL.into_iter().filter(|p| p.enabled(config)).collect();
    if on.is_empty() {
        return html! {};
    }
    card(
        "Reports you turned on",
        Some("Read-only. Each shows a recorded file, not a live check."),
        html! {
            ul.opt-in-links { @for p in on { li { a href=(p.path()) { (p.title()) } ". " (p.sentence()) } } }
        },
    )
}

/// How old a recorded file says it is: current, stale, or dated in the future. Nothing when there
/// is no accepted file to judge (the panel then says what is wrong with it).
fn age(member: &Value, key: &str, now: f64) -> Markup {
    match member.get(key).and_then(|v| v.get("generated_at_unix")).and_then(Value::as_u64) {
        Some(made) => age_of(made, now),
        None => html! {},
    }
}

/// [`age`] of a file made at `made` (Unix seconds).
fn age_of(made: u64, now: f64) -> Markup {
    if !now.is_finite() || now < 0.0 {
        return notice(
            Tone::Unknown,
            "Age not known.",
            "The console's clock could not be read, so this file's age cannot be judged.",
        );
    }
    let now = now.floor() as u64;
    if made > now.saturating_add(FUTURE_SKEW_SECONDS) {
        notice(
            Tone::Unknown,
            "Unqualified: dated in the future.",
            "The file says it was made after now, so its time cannot be trusted and nothing here is taken as current.",
        )
    } else if now.saturating_sub(made) > STALE_AFTER_SECONDS {
        notice(Tone::Warn, "Stale.", "The file was made more than a day ago. It may not describe what is true now.")
    } else {
        notice(
            Tone::Info,
            "Recorded, not live.",
            "This is what a file says. The console did not check it against anything running.",
        )
    }
}

/// Whether a file made at `made` is neither stale nor dated in the future at `now`: what
/// [`age_of`] calls recorded. Not known is not recent.
fn recent(made: Option<u64>, now: f64) -> bool {
    made.is_some_and(|made| {
        let age = now - made as f64;
        now >= 0.0 && (-(FUTURE_SKEW_SECONDS as f64)..=STALE_AFTER_SECONDS as f64).contains(&age)
    })
}

fn release_impact(config: &Config, now: f64) -> Markup {
    let compat = config
        .release_compat_manifest
        .as_deref()
        .map(|path| compat::member(optional_private_read(path, compat::MAX_COMPAT_JSON_BYTES)));
    html! {
        @match &compat {
            Some(member) => { (age(member, "manifest", now)) @if let Some(m) = compat::render_member(Some(member)) { (m) } }
            None => (card("Release and recovery compatibility", None,
                notice(Tone::Unknown, "Not set up.", "No compatibility manifest is configured. Nothing about compatibility is inferred."))),
        }
        @match config.release_onboarding_input.as_deref() {
            Some(path) => (onboarding(path)),
            None => (card(ONBOARDING, None,
                notice(Tone::Unknown, "Not set up.", "No release and onboarding document is configured. Nothing about a change or a machine is inferred."))),
        }
    }
}

const ONBOARDING: &str = "Change impact and onboarding";

fn onboarding(path: &std::path::Path) -> Markup {
    let refused = |why: &str, code: &str| {
        card(
            ONBOARDING,
            None,
            html! {
                (notice(Tone::Unknown, "The release and onboarding document is not shown.", why))
                p.fine { "Code: " code { (code) } ". Nothing about a change or a machine is inferred from it." }
            },
        )
    };
    match optional_private_read(path, release_onboarding::MAX_INPUT_BYTES) {
        Err(why @ Unavailable::Missing) => refused("The configured file is missing.", why.code()),
        Err(why) => refused("The configured file could not be read as a private file.", why.code()),
        Ok(bytes) => match release_onboarding::summarize(Some(&bytes)) {
            Ok(summary) => html! {
                (crate::views::release_onboarding::render_release_onboarding(summary.as_ref()))
                p.fine { "The document carries no time of its own, so its age is not known." }
            },
            Err(e) => refused("The configured file was refused.", e.code()),
        },
    }
}

/// Why a file is not shown: the words and the code.
type NotShown = (&'static str, &'static str);

/// Read one configured file and check it.
fn checked<T>(
    path: &std::path::Path,
    limit: usize,
    parse: fn(&[u8]) -> Result<T, &'static str>,
) -> Result<T, NotShown> {
    match optional_private_read(path, limit) {
        Ok(bytes) => parse(&bytes).map_err(|code| ("The configured file was refused.", code)),
        Err(why @ Unavailable::Missing) => Err(("The configured file is missing.", why.code())),
        Err(why) => Err(("The configured file could not be read as a private file.", why.code())),
    }
}

fn not_shown(title: &str, what: &str, (why, code): NotShown) -> Markup {
    card(
        title,
        None,
        html! {
            (notice(Tone::Unknown, &format!("The {what} is not shown."), why))
            p.fine { "Code: " code { (code) } ". Nothing is inferred from it." }
        },
    )
}

fn not_set_up(title: &str, what: &str) -> Markup {
    card(
        title,
        None,
        notice(Tone::Unknown, "Not set up.", &format!("No {what} is configured. Nothing about it is inferred.")),
    )
}

/// [`age_of`] a file that may say its writer had no clock.
fn age_or_unknown(made: Option<u64>, now: f64) -> Markup {
    match made {
        Some(made) => age_of(made, now),
        None => notice(Tone::Unknown, "Age not known.", "Whoever made the file had no clock to date it by."),
    }
}

fn backlog(path: &std::path::Path, now: f64) -> Markup {
    match checked(path, notification_backlog::MAX_BACKLOG_JSON_BYTES, notification_backlog::parse) {
        Ok(b) => html! { (age_or_unknown(b.observed_at(), now)) (notification_backlog::render(&b)) },
        Err(why) => not_shown("Notification backlog", "notification backlog", why),
    }
}

fn backups(path: &std::path::Path, now: f64) -> Markup {
    match checked(path, backup_posture::MAX_POSTURE_JSON_BYTES, backup_posture::parse) {
        Ok(b) => {
            html! { (age_or_unknown(b.evaluated_at(), now)) (backup_posture::render(&b, now, recent(b.evaluated_at(), now))) }
        }
        Err(why) => not_shown(backup_posture::TITLE, "backup posture report", why),
    }
}

fn posture(path: &std::path::Path, now: f64) -> Markup {
    match checked(path, posture_pack::MAX_REPORT_JSON_BYTES, posture_pack::parse) {
        Ok(r) => {
            html! { (age_or_unknown(r.evaluated_at(), now)) (posture_pack::render(&r, now, recent(r.evaluated_at(), now))) }
        }
        Err(why) => not_shown(posture_pack::TITLE, "host posture report", why),
    }
}

/// The report carries no time, so the page itself says its age is not known.
fn custody(path: &std::path::Path) -> Markup {
    match checked(path, custody_audit::MAX_REPORT_JSON_BYTES, custody_audit::parse) {
        Ok(r) => custody_audit::render(&r),
        Err(why) => not_shown(custody_audit::TITLE, "case custody audit", why),
    }
}

fn updates(path: &std::path::Path, now: f64) -> Markup {
    match checked(path, update_status::MAX_UPDATE_STATUS_JSON_BYTES, update_status::parse) {
        Ok(r) => {
            html! { (age_or_unknown(r.checked_at(), now)) (update_status::render(&r, now, recent(r.checked_at(), now))) }
        }
        Err(why) => not_shown(update_status::TITLE, "update status", why),
    }
}

/// Recovery first: that a released machine's credentials are still pending must not be missed.
fn readiness(config: &Config, now: f64) -> Markup {
    let recovery = config
        .recovery_checklist_input
        .as_deref()
        .map(|path| checked(path, recovery_checklist::CHECKLIST_JSON_LIMITS.max_bytes, recovery_checklist::parse));
    let action = config
        .action_readiness_input
        .as_deref()
        .map(|path| checked(path, action_readiness::READINESS_JSON_LIMITS.max_bytes, action_readiness::parse));
    let standing = match &action {
        Some(Ok(a)) => {
            let ((tone, words), lease) = a.helper_words(now);
            let lease = match lease {
                Some(true) => Known::Said(Tone::Info, "Its end was verified when that was recorded"),
                Some(false) => Known::Said(Tone::Warn, "Its end was not verified when that was recorded"),
                None => Known::NotKnown,
            };
            Standing { readiness: Known::Said(tone, words), lease, breaker: Known::NotKnown }
        }
        Some(Err(_)) => Standing { readiness: Known::NotKnown, ..Standing::NOTHING },
        None => Standing::NOTHING,
    };
    html! {
        @if let (Some(Ok(r)), Some(Ok(a))) = (&recovery, &action) && r.case_id() != a.case_id() {
            (notice(Tone::Warn, "Two different cases.", "The two files below are about different cases. Do not read one as the other's."))
        }
        @match recovery {
            Some(Ok(c)) => { (age_or_unknown(c.evaluated_at(), now)) (recovery_checklist::render(&c, now)) }
            Some(Err(why)) => (not_shown(recovery_checklist::TITLE, "recovery checklist", why)),
            None => (not_set_up(recovery_checklist::TITLE, "recovery checklist")),
        }
        @match action {
            Some(Ok(r)) => { (age_or_unknown(r.evaluated_at(), now)) (action_readiness::render(&r, now)) }
            Some(Err(why)) => (not_shown(action_readiness::TITLE, "readiness verdict", why)),
            None => (not_set_up(action_readiness::TITLE, "readiness verdict")),
        }
        (approval_helper::panel(standing))
    }
}

#[cfg(test)]
#[path = "opt_in_tests.rs"]
mod tests;
