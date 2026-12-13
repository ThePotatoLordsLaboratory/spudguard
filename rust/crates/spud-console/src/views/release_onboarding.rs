//! Read-only release change-impact and onboarding summary panel.
//!
//! Off by default: drawn only on the opt-in page [`crate::opt_in::OptInPage::ReleaseImpact`],
//! when its document is configured. Given no summary it renders nothing. Names are redacted and
//! made safe ([`shown`]), and every value is escaped by maud; there are no
//! scripts, styles, forms, links or external URLs, and every status word is
//! fixed text from the projection's closed vocabularies.

#![forbid(unsafe_code)]

use maud::{Markup, html};

use crate::{
    logic::Tone,
    redact::shown,
    release_onboarding::{
        BackupState, ChangeImpact, CheckState, Direction, Hazard, Item, LIMITS_TEXT, MAX_NAME_BYTES,
        MAX_RECEIPT_ID_BYTES, Onboarding, Qualification, ReceiptRef, ServiceEffect, Summary, Target, TargetState,
    },
};

use super::{card, kv_text, notice, safe_text};

/// Complete markup ceiling for the largest accepted document. Checked by a test, not truncated here.
pub const MAX_RELEASE_ONBOARDING_HTML_BYTES: usize = 512 * 1024;

const HEX_CHARS: usize = 64;

/// The panel for an opt-in summary; empty markup when none is supplied.
pub fn render_release_onboarding(summary: Option<&Summary>) -> Markup {
    let Some(summary) = summary else { return html! {} };
    html! {
        (notice(Tone::Info, "Release and onboarding summary.", LIMITS_TEXT))
        @if let Some(change) = summary.change_impact() { (change_card(change)) }
        @if let Some(onboarding) = summary.onboarding() { (onboarding_card(onboarding)) }
        p.card-sub { "Summary digest (SHA-256): " (hex(summary.digest())) }
    }
}

fn hex(value: &str) -> String {
    safe_text(value, HEX_CHARS)
}

fn word(value: &str) -> String {
    shown(value, MAX_NAME_BYTES)
}

fn receipt(r: &ReceiptRef) -> String {
    format!("{} (SHA-256 {})", shown(&r.id, MAX_RECEIPT_ID_BYTES), hex(&r.sha256))
}

fn opt_receipt(r: Option<&ReceiptRef>) -> String {
    r.map_or_else(|| "None supplied".to_owned(), receipt)
}

fn qualification_tone(q: Qualification) -> Tone {
    match q {
        Qualification::Missing | Qualification::Unqualified => Tone::Bad,
        Qualification::Implemented | Qualification::Reviewed => Tone::Warn,
        // Qualified is still a reading of receipts, never a health claim.
        Qualification::Qualified => Tone::Info,
    }
}

fn hazard_text(h: &Hazard) -> String {
    match h {
        Hazard::OneWayWithoutVerifiedBackup { kind } => format!(
            "Blocking: {} upgrade is one-way and no verified backup receipt covers the current release.",
            kind.words()
        ),
        Hazard::Downgrade { kind } => {
            format!("Blocking: {} goes back to an older version; the older build may not read newer state.", kind.words())
        }
        Hazard::DependencyFailed { name } => format!("Blocking: dependency check {} failed.", word(name)),
        Hazard::DependencyNotRun { name } => format!("Blocking: dependency check {} was not run.", word(name)),
        Hazard::RollbackTargetNotCurrent => "Blocking: the rollback target is not the current commit.".to_owned(),
        Hazard::OneWayNeedsRestore { kind } => {
            format!("Caution: {} upgrade is one-way; going back needs the backup restore.", kind.words())
        }
        Hazard::RollbackNotRehearsed => "Caution: no rollback rehearsal receipt supplied.".to_owned(),
    }
}

fn change_card(c: &ChangeImpact) -> Markup {
    let backup = match c.backup.state {
        BackupState::Verified => "Verified receipt bound to the current commit and artifact",
        BackupState::Unqualified => "Unqualified: receipt not verified or not bound to the current release",
        BackupState::Missing => "Missing: no backup receipt",
    };
    let restarted: Vec<&str> =
        c.services.iter().filter(|s| s.effect == ServiceEffect::Restarted).map(|s| s.name.as_str()).collect();
    let reloaded: Vec<&str> =
        c.services.iter().filter(|s| s.effect == ServiceEffect::Reloaded).map(|s| s.name.as_str()).collect();
    let untouched: Vec<&str> =
        c.services.iter().filter(|s| s.effect == ServiceEffect::Untouched).map(|s| s.name.as_str()).collect();
    let names = |v: &[&str]| if v.is_empty() { "None named".to_owned() } else { v.iter().map(|n| word(n)).collect::<Vec<_>>().join(", ") };
    let body = html! {
        (notice(qualification_tone(c.qualification), c.qualification.words(), ""))
        (kv_text(vec![
            ("Role", c.role.words().to_owned()),
            ("Current commit", hex(&c.current.commit)),
            ("Candidate commit", hex(&c.candidate.commit)),
            ("Current artifact (SHA-256)", hex(&c.current.artifact_sha256)),
            ("Candidate artifact (SHA-256)", hex(&c.candidate.artifact_sha256)),
            ("Backup before upgrade", backup.to_owned()),
            ("Backup receipt", opt_receipt(c.backup.receipt.as_ref())),
            ("Restarted", names(&restarted)),
            ("Reloaded", names(&reloaded)),
            ("Untouched", names(&untouched)),
            ("Rollback target commit", hex(&c.rollback_target_commit)),
            ("Rollback rehearsal receipt", opt_receipt(c.rollback_rehearsal.as_ref())),
            ("Implementation receipt", opt_receipt(c.evidence.implemented.as_ref())),
            ("Review receipt", opt_receipt(c.evidence.reviewed.as_ref())),
            ("Qualification receipt", opt_receipt(c.evidence.qualified.as_ref())),
        ]))
        h3 { "Version changes" }
        @if c.transitions.is_empty() {
            p { "No schema, rule or checkpoint version changes." }
        } @else {
            ul { @for t in &c.transitions {
                li { (t.kind.words()) " " (t.from) " to " (t.to) " · " (match t.direction {
                    Direction::UpgradeTwoWay => "two-way upgrade",
                    Direction::UpgradeOneWay => "one-way upgrade",
                    Direction::Downgrade => "downgrade",
                }) }
            } }
        }
        h3 { "Rollback and recovery dependencies" }
        @if c.dependencies.is_empty() {
            p { "None named." }
        } @else {
            ul { @for d in &c.dependencies {
                li { (word(&d.name)) " · " (match d.check {
                    CheckState::Passed => "passed",
                    CheckState::Failed => "failed",
                    CheckState::NotRun => "not run",
                }) " · receipt " (opt_receipt(d.receipt.as_ref())) }
            } }
        }
        h3 { "Hazards" }
        @if c.hazards.is_empty() {
            p { "None derived from this document." }
        } @else {
            ul { @for h in &c.hazards { li { (hazard_text(h)) } } }
        }
    };
    card("Change impact", Some("Current and candidate release, from the supplied receipts"), body)
}

fn item_row(label: &'static str, i: &Item) -> (&'static str, String) {
    let text = match &i.receipt {
        Some(r) => format!("{} · {}", i.state.words(), receipt(r)),
        None => i.state.words().to_owned(),
    };
    (label, text)
}

fn target_section(t: &Target) -> Markup {
    let tone = match t.state {
        TargetState::Observed => Tone::Info,
        TargetState::Unqualified => Tone::Warn,
        TargetState::Missing => Tone::Bad,
    };
    let open = t.gates.iter().filter(|g| g.open).count();
    html! {
        section aria-label=(word(&t.label)) {
            h3 { (word(&t.label)) " · " (t.role.words()) }
            (notice(tone, t.state.words(), ""))
            (kv_text(vec![
                item_row("Custody", &t.custody),
                item_row("Qualification", &t.qualification),
                item_row("Telemetry", &t.telemetry),
                item_row("Black box", &t.black_box),
                ("Open gates", open.to_string()),
            ]))
            @if !t.gates.is_empty() {
                ul { @for g in &t.gates {
                    li { (word(&g.name)) " · " (if g.open { "open (blocking)" } else { "cleared" })
                        " · receipt " (opt_receipt(g.receipt.as_ref())) }
                } }
            }
        }
    }
}

fn onboarding_card(o: &Onboarding) -> Markup {
    let body = html! { @for t in o.targets() { (target_section(t)) } };
    card("Onboarding", Some("Each listed target's checklist, from the supplied receipts"), body)
}
