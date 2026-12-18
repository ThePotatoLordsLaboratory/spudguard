//! Actions & Quarantine (Wave 35G): the site's operating mode (Trial, Learning, Live), the
//! emergency stop, the network hosts that can quarantine a machine, the per-machine allowlist,
//! the action playbooks, the quarantine leases with Line 3's bounded repair, and the sanitized
//! case to share with the community.
//!
//! Every switch is a plain form with a button (`aria-pressed`), drawn as a pill by the
//! stylesheet: no script, the same on a phone and a desk. A switch is a form only for a session
//! that may press it (a live admin unlock, or sign-in for the community share); in the demo, and
//! for everyone else, it is the same pill as a span (`data-on`, `aria-disabled`), with one line
//! that says why. Every word a
//! bridge or Line 3 gave is untrusted: it is redacted and cut before it is drawn. An endpoint is
//! drawn without its scheme.

use maud::{Markup, html};
use spud_proto::types::Severity;

use super::desk::{Desk, Draw, Field};
use super::{badge, line_mark, notice};
use crate::bridges::{
    ActionPlaybook, AllowedActionHost, CommunityBatchExportArtifact, CommunityExportArtifact, HostActionPermission,
    NetworkHostAuth, NetworkHostConfig, NetworkHostKind, QuarantineDashboardSnapshot, QuarantineLeaseView,
    QuarantineToolVerb, RepairSessionView, SiteOperatingMode,
};
use crate::logic::Tone;
use spud_response::action_playbooks::PlaybookStepKind;

/// The Actions & Quarantine category of Settings.
pub const ACTIONS_PATH: &str = "/settings?tab=actions";
/// Its card.
pub const ACTIONS_ANCHOR: &str = "/settings?tab=actions#actions-quarantine";
/// The network hosts.
pub const NETWORK_HOSTS_ANCHOR: &str = "/settings?tab=actions#network-hosts";
/// The per-machine allowlist.
pub const ALLOWLIST_ANCHOR: &str = "/settings?tab=actions#allowlist";
/// The site's operating mode.
pub const SITE_MODE_ANCHOR: &str = "/settings?tab=mode#site-mode";
/// The one emergency stop, at the top of Actions & Quarantine (Wave 36A).
pub const EMERGENCY_STOP_ANCHOR: &str = "/settings?tab=actions#emergency-stop";
/// The action playbooks.
pub const ACTION_PLAYBOOKS_ANCHOR: &str = "/playbooks#action-playbooks";
/// What the community share says first.
pub const COMMUNITY_PROMISE: &str = "Opt-in, and never uploaded by SpudGuard. The scrub replaces the addresses, MACs, host names, user names, home paths, private domains, keys and tokens it recognises, and the console refuses a bundle in which it still finds one. It cannot know every private word: read it before you share it.";
/// The community share's heading (Wave 36A).
pub const COMMUNITY_HEADING: &str = "Prepare a case for sharing";
/// The community share's lead line (Wave 36A).
pub const COMMUNITY_LEAD: &str = "Review the exported text before sharing it.";
/// The community batch's heading (Wave 38B).
pub const COMMUNITY_BATCH_HEADING: &str = "Batch export sanitized cases for sharing (up to 5,000)";
/// Where the community batch is: on the case list.
pub const COMMUNITY_BATCH_ANCHOR: &str = "/case-list#community-batch-share";
/// What the community batch says first.
pub const COMMUNITY_BATCH_PROMISE: &str = "Opt-in: nothing is ever sent automatically. Keys, passwords, tokens, IP addresses, MAC addresses, e-mail addresses, private host names and home paths are scrubbed from every case before you download, and a case in which the check still finds one is left out. The scrub cannot know every private word: read the preview before you share the file.";
/// The link from a case's community share to the batch.
pub const COMMUNITY_BATCH_JUMP: &str = "Want to share many cases at once? Batch export up to 5,000 sanitized cases";
/// What the protected machines say.
pub const PROTECTED: &str = "Protected \u{2014} never quarantined";

/// Longest untrusted text drawn in one piece.
const TEXT_CHARS: usize = 400;

/// Untrusted words, redacted and cut.
fn said(raw: &str) -> String {
    crate::redact::shown(raw, TEXT_CHARS)
}

/// Seconds as a short span: "25 min", "1 h 5 min", "40 s".
pub fn span(secs: i64) -> String {
    let secs = secs.max(0);
    match secs {
        0..=59 => format!("{secs} s"),
        60..=3599 => format!("{} min", secs / 60),
        _ if secs % 3600 / 60 == 0 => format!("{} h", secs / 3600),
        _ => format!("{} h {} min", secs / 3600, secs % 3600 / 60),
    }
}

/// An endpoint as the page draws it: without `http://` or `https://`, and with no secret. A
/// loopback plain-HTTP endpoint is named as one.
pub fn endpoint_shown(endpoint: &str) -> (String, &'static str) {
    let (rest, how) = if let Some(rest) = endpoint.strip_prefix("https://") {
        (rest, "HTTPS")
    } else if let Some(rest) = endpoint.strip_prefix("http://") {
        (rest, "loopback, plain")
    } else if let Some(rest) = endpoint.strip_prefix("ssh://") {
        (rest, "SSH, forced command")
    } else {
        (endpoint, "on this machine")
    };
    (super::safe_text(rest, 120), how)
}

/// The provider's short name, for its pill.
pub fn kind_pill(kind: NetworkHostKind) -> &'static str {
    match kind {
        NetworkHostKind::Unifi => "UniFi",
        NetworkHostKind::Proxmox => "Proxmox VE",
        NetworkHostKind::Opnsense => "OPNsense",
        NetworkHostKind::Pfsense => "pfSense",
        NetworkHostKind::Mikrotik => "MikroTik",
        NetworkHostKind::Openwrt => "OpenWrt",
        NetworkHostKind::LinuxNftables => "Linux nftables",
        NetworkHostKind::Webhook => "Signed Webhook",
    }
}

fn kind_of_code(code: &str) -> Option<NetworkHostKind> {
    NetworkHostKind::parse(code)
}

/// Every way to sign in to a network host: code and words.
pub const AUTH_CHOICES: [(&str, &str); 7] = [
    ("api_key_header", "API key in a header"),
    ("bearer", "Bearer token"),
    ("basic", "Username and password"),
    ("hmac_sha256", "HMAC-SHA256 signed (webhook)"),
    ("proxmox_token", "Proxmox VE API token"),
    ("ssh_forced_command", "SSH key with a forced command"),
    ("none", "None (this machine's own nftables)"),
];

/// The code of an auth way.
pub fn auth_code(auth: NetworkHostAuth) -> &'static str {
    match auth {
        NetworkHostAuth::None => "none",
        NetworkHostAuth::ApiKeyHeader => "api_key_header",
        NetworkHostAuth::Bearer => "bearer",
        NetworkHostAuth::Basic => "basic",
        NetworkHostAuth::HmacSha256 => "hmac_sha256",
        NetworkHostAuth::ProxmoxToken => "proxmox_token",
        NetworkHostAuth::SshForcedCommand => "ssh_forced_command",
    }
}

/// The auth way of a code.
pub fn auth_of_code(code: &str) -> Option<NetworkHostAuth> {
    [
        NetworkHostAuth::None,
        NetworkHostAuth::ApiKeyHeader,
        NetworkHostAuth::Bearer,
        NetworkHostAuth::Basic,
        NetworkHostAuth::HmacSha256,
        NetworkHostAuth::ProxmoxToken,
        NetworkHostAuth::SshForcedCommand,
    ]
    .into_iter()
    .find(|a| auth_code(*a) == code)
}

fn severity_words(s: Severity) -> &'static str {
    match s {
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
        Severity::Critical => "Critical",
    }
}

fn step_words(s: PlaybookStepKind) -> &'static str {
    match s {
        PlaybookStepKind::QuarantineViaNetworkHost => "Network-Host Quarantine",
        PlaybookStepKind::CaptureBlackboxForensics => "Black-Box Capture",
        PlaybookStepKind::BlockRemoteAttackerIp => "Block Remote Attacker",
        PlaybookStepKind::Line3QuarantineInspect => "Line 3 Bounded Inspect",
        PlaybookStepKind::Line3QuarantineRepair => "Line 3 Bounded Repair",
        PlaybookStepKind::AwaitOwnerOrTtlRelease => "Owner/TTL Release",
    }
}

/// What the mode says on the Playbooks page: Trial, Learning \u{2014} Dry-Run, Live, or the
/// emergency stop over all three.
pub fn mode_words(mode: SiteOperatingMode, stop: bool) -> (&'static str, Tone) {
    match (stop, mode) {
        (true, _) => ("Actions stopped", Tone::Bad),
        (false, SiteOperatingMode::Trial) => ("Trial", Tone::Info),
        (false, SiteOperatingMode::Learning) => ("Learning \u{2014} Dry-Run", Tone::Warn),
        (false, SiteOperatingMode::Live) => ("Live", Tone::Ok),
    }
}

/// The plain-English explanation of each mode.
pub fn mode_explanation(mode: SiteOperatingMode) -> &'static str {
    match mode {
        SiteOperatingMode::Trial => {
            "The default. Watch-only with test alerts: SpudGuard takes no action and simulates none."
        }
        SiteOperatingMode::Learning => {
            "Live sensors, cases and routines. Action playbooks run as dry-run \u{201c}would act\u{201d} simulations: no machine and no network is changed."
        }
        SiteOperatingMode::Live => {
            "Enabled action playbooks act, only on allowlisted machines, only when positive signs of attack meet their threshold \u{2014} still behind the protected-host denylist, the circuit breaker and the Emergency Stop."
        }
    }
}

// ------------------------------------------------------------------------------- the switches

/// Why a switch drawn as a span cannot be pressed: the demo's sample, or a look without a live
/// admin unlock.
const SAMPLE_LOCK: &str = "Sample: nothing to press";
const UNLOCK_LOCK: &str = "Read-only: unlock admin settings to change it";
const PROTECTED_LOCK: &str = "Locked: protected infrastructure";

/// The pill's inside: its track and knob, `ON` or `OFF`, and its stable label; on a pill that
/// cannot be pressed, the reason under the label (Wave 36A).
pub fn switch_inside(on: bool, label: &str, lock: Option<&str>) -> Markup {
    html! {
        span.sg-switch-track aria-hidden="true" { span.sg-switch-thumb {} }
        span.sg-switch-state { (if on { "ON" } else { "OFF" }) }
        span.sg-switch-label { (label) @if let Some(why) = lock { span.sg-switch-why { (why) } } }
    }
}

/// A toggle switch: a form that sends `enabled` as the other value, with `fields` besides; in
/// the demo, or for a look that may not press it, the same pill, disabled, saying why. `label`
/// is the switch's stable name (`Enable <playbook>`); `aria-pressed` says whether it is on.
pub fn switch(draw: Option<Draw<'_>>, action: &str, fields: &[(&str, &str)], on: bool, label: &str) -> Markup {
    html! {
        @match draw {
            Some(Draw::Form(csrf)) => form.sg-switch-form method="post" action=(action) {
                input type="hidden" name="csrf" value=(csrf);
                @for (name, value) in fields { input type="hidden" name=(name) value=(value); }
                input type="hidden" name="enabled" value=(if on { "false" } else { "true" });
                button.sg-switch type="submit" aria-pressed=(if on { "true" } else { "false" }) { (switch_inside(on, label, None)) }
            },
            Some(Draw::Preview) => div.sg-switch-form {
                span.sg-switch data-on=(if on { "true" } else { "false" }) aria-disabled="true" { (switch_inside(on, label, Some(SAMPLE_LOCK))) }
            },
            None => div.sg-switch-form {
                span.sg-switch data-on=(if on { "true" } else { "false" }) aria-disabled="true" { (switch_inside(on, label, Some(UNLOCK_LOCK))) }
            },
        }
    }
}

/// A switch that cannot be pressed by anyone: a protected machine's.
fn locked_switch(label: &str) -> Markup {
    html! {
        div.sg-switch-form {
            span.sg-switch.sg-switch-locked data-on="false" aria-disabled="true" { (switch_inside(false, label, Some(PROTECTED_LOCK))) }
        }
    }
}

/// A button that sends a form of its own, or in the demo and for a look that may not press it,
/// its look.
fn action_button(draw: Option<Draw<'_>>, action: &str, fields: &[(&str, &str)], label: &str, class: &str) -> Markup {
    html! {
        @match draw {
            Some(Draw::Form(csrf)) => form.sg-action-form method="post" action=(action) {
                input type="hidden" name="csrf" value=(csrf);
                @for (name, value) in fields { input type="hidden" name=(name) value=(value); }
                button type="submit" class={ "button " (class) } { (label) }
            },
            _ => div.sg-action-form { span class={ "button preview " (class) } aria-disabled="true" { (label) } },
        }
    }
}

/// The three-segment operating-mode control: one form, one button for each mode, the selected
/// one with its check mark (drawn, not read: `aria-pressed` says it).
pub fn mode_bar(draw: Option<Draw<'_>>, current: SiteOperatingMode) -> Markup {
    let segment = |m: SiteOperatingMode, submit: bool| {
        let pressed = if m == current { "true" } else { "false" };
        let inside = html! {
            @if m == current { span.sg-mode-check aria-hidden="true" {} }
            span.sg-mode-name { (m.label()) }
        };
        html! {
            @if submit { button.sg-mode type="submit" name="mode" value=(m.code()) aria-pressed=(pressed) { (inside) } }
            @else { span.sg-mode data-on=(pressed) aria-disabled="true" { (inside) } }
        }
    };
    html! {
        @match draw {
            Some(Draw::Form(csrf)) => form.sg-mode-bar method="post" action="/actions/mode" role="group" aria-label="Operating mode" {
                input type="hidden" name="csrf" value=(csrf);
                @for m in SiteOperatingMode::ALL { (segment(m, true)) }
            },
            _ => div.sg-mode-bar role="group" aria-label="Operating mode" {
                @for m in SiteOperatingMode::ALL { (segment(m, false)) }
            },
        }
    }
}

/// The label of the emergency stop's one button (Wave 36A).
pub const STOP_LABEL: &str = "Stop actions and request release";

/// " · N releases pending", or nothing when none is.
fn pending_words(pending: usize) -> String {
    match pending {
        0 => String::new(),
        1 => " \u{b7} 1 release pending".to_owned(),
        n => format!(" \u{b7} {n} releases pending"),
    }
}

/// The one authoritative emergency stop (`id="emergency-stop"`), at the top of Actions &
/// Quarantine: one solid danger button that stops every action playbook and asks every network
/// host to release what it holds; while it is on, "Actions stopped" with the releases not yet
/// confirmed, a retry while any remain, and the button that turns it off again.
pub fn kill_switch(draw: Option<Draw<'_>>, stop: bool, pending: usize) -> Markup {
    html! {
        section.sg-kill-switch id="emergency-stop" aria-labelledby="emergency-stop-h" {
            h3 id="emergency-stop-h" { "Emergency stop" }
            @if stop {
                p.sg-kill-state role="status" { (line_mark(Tone::Bad)) strong { "Actions stopped" } (pending_words(pending)) }
                p.small { "No action playbook acts and nothing new is quarantined until the stop is turned off." }
                div.sg-row-actions {
                    @if pending > 0 { (action_button(draw, "/actions/emergency-stop", &[("stop", "true")], "Retry release", "sg-kill")) }
                    (action_button(draw, "/actions/emergency-stop", &[("stop", "false")], "Turn the emergency stop off", "sg-kill-off"))
                }
            } @else {
                p { "Stops every action playbook at once and asks each network host to release the " (pending) (if pending == 1 { " machine" } else { " machines" }) " it holds now." }
                (action_button(draw, "/actions/emergency-stop", &[("stop", "true")], STOP_LABEL, "sg-kill"))
            }
        }
    }
}

/// The concise stopped banner on the Mode tab, linking to the one emergency stop; nothing when
/// actions are not stopped.
fn stop_banner(s: &QuarantineDashboardSnapshot, now: f64) -> Markup {
    html! {
        @if s.emergency_stop {
            p.sg-stop-banner role="status" {
                (line_mark(Tone::Bad)) strong { "Actions stopped" } (pending_words(held(s, now).len())) " "
                a href=(EMERGENCY_STOP_ANCHOR) { "Go to the emergency stop" }
            }
        }
    }
}

/// Every lease that still holds its machine, of both lists, once each: a lease whose release is
/// not confirmed is never hidden behind a dry run or the list it was put in.
pub fn held(s: &QuarantineDashboardSnapshot, now: f64) -> Vec<&QuarantineLeaseView> {
    let mut out: Vec<&QuarantineLeaseView> = Vec::new();
    for l in s.active_leases.iter().chain(&s.recent_leases) {
        if l.holds(now) && !out.iter().any(|o| o.lease_id == l.lease_id) {
            out.push(l);
        }
    }
    out
}

/// What the cards say when the bridge could not be read.
fn unread(code: &str) -> Markup {
    notice(
        Tone::Unknown,
        "Not known.",
        &format!(
            "Actions & Quarantine could not be read ({}). Nothing is shown as on.",
            crate::bridges::code_or(Some(code), "not_known")
        ),
    )
}

// ------------------------------------------------------------------- Settings: operating mode

/// Truthful provider-specific auto-expiry and manager-reachability guarantees shown before and
/// after saving a network host.
fn provider_guarantees(kind: NetworkHostKind, endpoint: &str) -> &'static str {
    let is_http = endpoint.starts_with("http://") || endpoint.starts_with("https://");
    let is_ssh = endpoint.starts_with("ssh://");
    match kind {
        NetworkHostKind::LinuxNftables if !is_http => {
            "Native nftables timeout and verified manager escape hatch (keeps loopback and manager ports open)."
        }
        NetworkHostKind::LinuxNftables => {
            "HTTP route is not supported for native nftables auto-expiry or escape hatch; use local or ssh://."
        }
        NetworkHostKind::Openwrt if is_ssh => {
            "Native nftables timeout and verified manager escape hatch over forced-command SSH."
        }
        NetworkHostKind::Openwrt => {
            "Manager-timed release over HTTP ubus; router firewall rules must keep the manager reachable (use ssh:// for native nftables auto-expiry and escape hatch)."
        }
        NetworkHostKind::Mikrotik if is_http => {
            "Router-side address-list timeout auto-expiry; place an allow rule to the manager above the quarantine block rule (no automatic manager escape hatch)."
        }
        NetworkHostKind::Mikrotik => {
            "Manager-timed release; place an allow rule to the manager above the quarantine block rule."
        }
        NetworkHostKind::Proxmox if is_http => {
            "Manager-timed guest firewall policy; the Proxmox API route adds and verifies manager escape-hatch allow rules."
        }
        NetworkHostKind::Proxmox => {
            "Manager-timed guest firewall policy; verify a Proxmox allow rule keeps the manager IP reachable."
        }
        NetworkHostKind::Unifi => {
            "Manager-timed client block; ensure the manager sits outside the blocked client/VLAN scope."
        }
        NetworkHostKind::Opnsense | NetworkHostKind::Pfsense => {
            "Manager-timed firewall alias block; place an allow rule to the manager above the quarantine block rule."
        }
        NetworkHostKind::Webhook => {
            "Manager-timed signed webhook; the receiving system is responsible for keeping the manager reachable and honoring release."
        }
    }
}

/// Notice rendered when Admin Mode is unlocked with a non-hardware method while
/// `require_hardware_key_for_live_quarantine` is enabled.
fn hardware_key_needed_note(what: &str) -> Markup {
    notice(
        Tone::Warn,
        "Security key or passkey unlock required.",
        &format!(
            "{what} requires Admin Mode unlocked with a WebAuthn passkey, YubiKey, or hardware SSH key. Lock Admin Mode and re-unlock at Settings → Admin access."
        ),
    )
}

/// The site's operating mode on Settings (`#site-mode`): any stop first, then the three
/// segments once, the active mode's explanation, and the other two folded under "Compare
/// modes". The emergency stop itself is on Actions & Quarantine, linked from here.
pub fn site_mode_card(desk: Desk<'_>, snap: Result<&QuarantineDashboardSnapshot, &str>, now: f64) -> Markup {
    let draw = desk.admin();
    html! {
        section.card.sg-site-mode id="site-mode" aria-labelledby="site-mode-h" {
            h2 id="site-mode-h" { "Operating mode" }
            p { "How far SpudGuard may go. Live starts actions: it may quarantine a machine through your own network host, then let Line 3 inspect and repair it while it is apart." }
            @if desk.needs_hardware_key() {
                (hardware_key_needed_note("Switching Quarantine to Live mode"))
            }
            @if let Some(Draw::Preview) = draw { (notice(Tone::Info, "A sample of the card.", "Nothing here can be pressed.")) }
            @match snap {
                Err(code) => (unread(code)),
                Ok(s) => {
                    (stop_banner(s, now))
                    (mode_bar(draw, s.operating_mode))
                    p.sg-mode-active { strong { (s.operating_mode.label()) ": " } (mode_explanation(s.operating_mode)) }
                    details.fold.sg-mode-compare {
                        summary { "Compare modes" }
                        dl.sg-mode-explain {
                            @for m in SiteOperatingMode::ALL.into_iter().filter(|m| *m != s.operating_mode) {
                                div { dt { (m.label()) } dd { (mode_explanation(m)) } }
                            }
                        }
                    }
                    p.small {
                        "Circuit breaker: at most " (s.max_quarantines_per_hour) " quarantines an hour. "
                        a href=(EMERGENCY_STOP_ANCHOR) { "Emergency stop" } " \u{b7} " a href=(ACTIONS_PATH) { "Actions & Quarantine" } " \u{b7} " a href=(ACTION_PLAYBOOKS_ANCHOR) { "Action playbooks" }
                    }
                }
            }
            (desk.admin_note(SITE_MODE_ANCHOR))
            p.small { "The monitoring switches below \u{2014} sensor cases and alert notifications \u{2014} are separate, and stay as they are." }
        }
    }
}

// ---------------------------------------------------------------- Settings: Actions & Quarantine

/// The Actions & Quarantine category of Settings.
pub fn actions_card(desk: Desk<'_>, snap: Result<&QuarantineDashboardSnapshot, &str>, now: f64) -> Markup {
    let draw = desk.admin();
    html! {
        section.card.sg-actions id="actions-quarantine" aria-labelledby="actions-quarantine-h" {
            h2 id="actions-quarantine-h" { "Actions & Quarantine" }
            p { "Use whatever network host you have \u{2014} a router, firewall, hypervisor or controller \u{2014} to isolate a machine that shows positive signs of attack, then let Line 3 inspect and repair it with confined, reversible tools while it is apart." }
            @if desk.needs_hardware_key() {
                (hardware_key_needed_note("Editing the allowlist, releasing a quarantine lease, or undoing a Line 3 repair"))
            }
            @if let Some(Draw::Preview) = draw { (notice(Tone::Info, "A sample of the page.", "Nothing here can be pressed.")) }
            (desk.admin_note(ACTIONS_ANCHOR))
            @match snap {
                Err(code) => (unread(code)),
                Ok(s) => {
                    (kill_switch(draw, s.emergency_stop, held(s, now).len()))
                    (leases_summary(draw, s, now))
                    (network_hosts_panel(draw, s))
                    (allowlist_panel(draw, s))
                }
            }
        }
    }
}

fn leases_summary(draw: Option<Draw<'_>>, s: &QuarantineDashboardSnapshot, now: f64) -> Markup {
    let holding = held(s, now);
    let rest: Vec<&QuarantineLeaseView> = s
        .active_leases
        .iter()
        .chain(&s.recent_leases)
        .filter(|l| !holding.iter().any(|h| h.lease_id == l.lease_id))
        .collect();
    let (mode, tone) = mode_words(s.operating_mode, s.emergency_stop);
    html! {
        section.sg-leases id="quarantine-leases" aria-labelledby="quarantine-leases-h" {
            h3 id="quarantine-leases-h" { "Active quarantines & dry-run ledger" }
            p { "Mode: " (badge(tone, mode)) " \u{b7} " (holding.len()) " held now \u{b7} " (rest.len()) " lately ended or simulated." }
            @if holding.is_empty() && rest.is_empty() { p.small { (line_mark(Tone::Ok)) "No machine is quarantined and nothing was simulated lately." } }
            @for l in holding.iter().chain(&rest) { (lease_card(draw, l, &s.network_hosts, now)) }
        }
    }
}

fn network_hosts_panel(draw: Option<Draw<'_>>, s: &QuarantineDashboardSnapshot) -> Markup {
    html! {
        section.sg-network-hosts id="network-hosts" aria-labelledby="network-hosts-h" {
            h3 id="network-hosts-h" { "Network hosts \u{2014} use whatever network host you have" }
            p.small { "A network host isolates a machine under a lease of 1 to 60 minutes. Auto-expiry and manager reachability depend on the host driver shown on each card below." }
            @if s.network_hosts.is_empty() { p { (line_mark(Tone::Info)) "None yet. Add the one your network already has below." } }
            ul.sg-host-list {
                @for h in &s.network_hosts {
                    @let (shown, how) = endpoint_shown(&h.endpoint);
                    li.sg-host id={ "network-host-" (h.id) } {
                        div.sg-host-head {
                            h4 { (super::safe_text(&h.label, 64)) }
                            span.sg-pill { (kind_pill(h.kind)) }
                        }
                        dl.sg-facts {
                            div { dt { "Id" } dd { code { (h.id) } } }
                            div { dt { "Endpoint" } dd { code.sg-id { (shown) } " (" (how) ")" } }
                            div { dt { "Lease" } dd { (span(i64::from(h.default_lease_secs))) } }
                            @if let Some(site) = &h.site_or_node { div { dt { "Site or node" } dd { (site) } } }
                            @if let Some(group) = &h.quarantine_vlan_or_group { div { dt { "Quarantine VLAN or group" } dd { (group) } } }
                            div { dt { "TLS pin" } dd { (if h.tls_pin_sha256.is_some() { "Pinned" } else { "Not pinned" }) } }
                            div { dt { "Isolation guarantees" } dd { (provider_guarantees(h.kind, &h.endpoint)) } }
                        }
                        div.sg-row-actions {
                            (switch(draw, "/actions/network-host/toggle", &[("id", &h.id)], h.enabled, &format!("Use {}", super::safe_text(&h.label, 64))))
                            (action_button(draw, "/actions/network-host/test", &[("id", &h.id)], "Test connection", "sg-test"))
                        }
                        (network_host_edit_form(draw, h))
                    }
                }
            }
            (network_host_add_form(draw))
            (repair_door_setup_guide())
        }
    }
}

const REPAIR_DOOR_LINE3_CMD: &str = "from=\"<manager-ip>\",command=\"/usr/local/libexec/spudguard/spudd repair-door --vault /var/lib/spudguard-repair-vault\",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty <manager-ssh-pubkey>";
const REPAIR_DOOR_NFT_CMD: &str = "from=\"<manager-ip>\",command=\"/usr/local/libexec/spudguard/spudd repair-door --vault /var/lib/spudguard-repair-vault --allow-nft\",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty <manager-ssh-pubkey>";

/// Read-only forced-command SSH setup guide for `spudd repair-door` (Wave 45A/46).
fn repair_door_setup_guide() -> Markup {
    html! {
        details.sg-add id="repair-door-setup" {
            summary { "Set up a Linux SSH repair door (spudd repair-door)" }
            p.small {
                "Pin the manager's SSH public key in the target host's " code { "authorized_keys" }
                " with a forced command and an owner-only (" code { "0700" } ") vault folder. No shell or port forwarding is exposed."
            }
            p.small { strong { "Line 3 inspection and exact undo only" } " (firewall changes refused):" }
            pre.cmd { code { (REPAIR_DOOR_LINE3_CMD) } }
            p.small { strong { "With opt-in Linux nftables quarantine" } " (adds " code { "--allow-nft" } "):" }
            pre.cmd { code { (REPAIR_DOOR_NFT_CMD) } }
            ul.small {
                li {
                    "Set " strong { "Quarantine VLAN, bridge or group" } " to " code { "host_local" }
                    " for host-local " code { "input" } "/" code { "output" }
                    " isolation on the target itself (keeps loopback, bidirectional manager ports, lazy-conntrack ACK replies and on-link IPv6 NDP open). Leave it blank for gateway " code { "forward" } " isolation."
                }
                li {
                    "After adding the host, use " strong { "Test connection" } " to run "
                    code { "spudguard-network-host probe" } " and verify reachability and " code { "--allow-nft" } " status before any lease."
                }
            }
        }
    }
}

/// The help under a network host's secret when it is edited: what keeps the kept one, and what
/// does not (Wave 36A, Astra P1 #6).
pub const EDIT_SECRET_HELP: &str = "Write only, never shown again. Leave it empty to keep the kept one, only while the endpoint, kind, sign-in method and TLS pin stay as they are: a changed connection needs its credentials typed again.";

/// "Add network host": a blank form (`action=add`) that never starts from an existing host's id.
fn network_host_add_form(draw: Option<Draw<'_>>) -> Markup {
    let kinds: Vec<(&str, &str)> = NetworkHostKind::ALL.iter().map(|k| (k.code(), k.label())).collect();
    let Some(d) = draw else {
        return html! { p.small { "Adding a network host needs a live admin unlock." } };
    };
    html! {
        details.sg-add id="add-network-host" {
            summary { "Add network host" }
            (d.post("/actions/network-host/save", html! {
                (d.hidden("action", "add"))
                div.fields {
                    (d.field(&Field::text("nh-id", "id", "Id", 48).required().help("Lowercase letters, digits, - and _. A new id: an existing host is changed with its own Edit.")))
                    (d.field(&Field::text("nh-label", "label", "Name", 64).required()))
                    (d.select("nh-kind", "kind", "Kind", &kinds, "unifi"))
                    (d.field(&Field::text("nh-endpoint", "endpoint", "Endpoint", 256).required().help("https and a host name or address, a loopback port, ssh with a host, or local for this machine's nftables. No password in it.")))
                    (d.select("nh-auth", "auth", "Signed in with", &AUTH_CHOICES, "api_key_header"))
                    (d.field(&Field::text("nh-secret", "secret", "Key, token, password, or SSH key path", 512).kind("password").help("Write only: kept by the manager, never shown again. For SSH forced command, enter the pre-provisioned private-key path on the manager host (never paste a raw multiline private key). Leave blank for none.")))
                    (d.field(&Field::text("nh-site", "site_or_node", "Site, node, address list or alias", 64)))
                    (d.field(&Field::text("nh-group", "quarantine_vlan_or_group", "Quarantine VLAN, bridge or group", 64).help("Use host_local for host-local Linux nftables; leave blank for gateway forward, or name a VLAN, bridge or group.")))
                    (d.field(&Field::number("nh-lease", "default_lease_secs", "Default lease", "seconds").value(Some("1800")).help("60 to 3600 seconds.")))
                    (d.field(&Field::text("nh-pin", "tls_pin_sha256", "TLS certificate SHA-256 pin (optional)", 64).help("64 hex digits, for a controller with its own certificate.")))
                }
                p.small { (line_mark(Tone::Info)) "A new network host starts switched off. Provider safety differs by driver and route: Linux nftables and OpenWrt over ssh:// enforce native timeout auto-expiry and a verified manager escape hatch; MikroTik HTTP sets router-side address-list timeouts (requires your manager allow rule); Proxmox API adds and verifies manager allow rules (manager-timed release); other HTTP/API drivers rely on manager-timed release and your firewall's manager allow rule." }
                div.acts { (d.main_button("Add network host")) }
            }))
        }
    }
}

/// "Edit network host": one host's own form (`action=edit`), its id fixed, its secret never drawn.
fn network_host_edit_form(draw: Option<Draw<'_>>, h: &NetworkHostConfig) -> Markup {
    let Some(d) = draw else { return html! {} };
    let kinds: Vec<(&str, &str)> = NetworkHostKind::ALL.iter().map(|k| (k.code(), k.label())).collect();
    let id = |what: &str| format!("nh-{}-{what}", h.id);
    let lease = h.default_lease_secs.to_string();
    let (shown, how) = endpoint_shown(&h.endpoint);
    let endpoint_help =
        format!("Now: {shown} ({how}). Leave it empty to keep it; a new endpoint needs the credentials again.");
    html! {
        details.sg-add id={ "edit-network-host-" (h.id) } {
            summary { "Edit network host" }
            (d.post("/actions/network-host/save", html! {
                (d.hidden("action", "edit"))
                (d.hidden("id", &h.id))
                p.small { "Id " code { (h.id) } " (fixed)" }
                div.fields {
                    (d.field(&Field::text(&id("label"), "label", "Name", 64).value(Some(h.label.as_str())).required()))
                    (d.select(&id("kind"), "kind", "Kind", &kinds, h.kind.code()))
                    (d.field(&Field::text(&id("endpoint"), "endpoint", "New endpoint (optional)", 256).help(&endpoint_help)))
                    (d.select(&id("auth"), "auth", "Signed in with", &AUTH_CHOICES, auth_code(h.auth)))
                    @let is_ssh_host = h.endpoint.starts_with("ssh://") || h.auth == NetworkHostAuth::SshForcedCommand;
                    @let edit_secret_help = if is_ssh_host {
                        "Leave empty to keep the current manager SSH identity path; do not paste a raw private key."
                    } else {
                        EDIT_SECRET_HELP
                    };
                    (d.field(&Field::text(&id("secret"), "secret", if is_ssh_host { "Manager SSH identity path" } else { "Key, token or password" }, 512).kind("password").help(edit_secret_help)))
                    (d.field(&Field::text(&id("site"), "site_or_node", "Site, node, address list or alias", 64).value(h.site_or_node.as_deref())))
                    (d.field(&Field::text(&id("group"), "quarantine_vlan_or_group", "Quarantine VLAN, bridge or group", 64).value(h.quarantine_vlan_or_group.as_deref()).help("Use host_local for host-local Linux nftables; leave blank for gateway forward, or name a VLAN, bridge or group.")))
                    (d.field(&Field::number(&id("lease"), "default_lease_secs", "Default lease", "seconds").value(Some(lease.as_str())).help("60 to 3600 seconds.")))
                    (d.field(&Field::text(&id("pin"), "tls_pin_sha256", "TLS certificate SHA-256 pin (optional)", 64).value(h.tls_pin_sha256.as_deref()).help("64 hex digits. Changing or clearing it needs the credentials again.")))
                }
                div.acts { (d.main_button("Save changes")) }
            }))
        }
    }
}

fn permission_words(p: HostActionPermission) -> &'static str {
    match p {
        HostActionPermission::Quarantine => "Quarantine",
        HostActionPermission::CollectEvidence => "Collect Evidence",
        HostActionPermission::Line3QuarantineInspect => "Line 3 Inspect",
        HostActionPermission::Line3QuarantineRepair => "Line 3 Reversible Repair",
        HostActionPermission::BlockRemoteIp => "Block Remote IP",
    }
}

fn allowlist_panel(draw: Option<Draw<'_>>, s: &QuarantineDashboardSnapshot) -> Markup {
    html! {
        section.sg-allowlist id="allowlist" aria-labelledby="allowlist-h" {
            h3 id="allowlist-h" { "Per-machine action allowlist" }
            p.small { "Empty by default: no machine is acted on until you add it here and switch it on. Each entry names the network host that isolates it and exactly what may be done." }
            @if s.allowlist_hosts.is_empty() { p { (line_mark(Tone::Info)) "No machine is allowlisted: every machine is watch-only." } }
            ul.sg-host-list {
                @for h in &s.allowlist_hosts {
                    li.sg-host id={ "allow-" (h.host_id) } {
                        div.sg-host-head { h4 { (h.host_id) } span.sg-pill { (if h.enabled { "Actions allowed" } else { "Watch-only" }) } }
                        dl.sg-facts {
                            div { dt { "Network host" } dd { code { (h.network_host_id) } } }
                            @if let Some(ip) = &h.target_ip { div { dt { "Address" } dd { code.sg-id { (ip) } } } }
                            @if let Some(mac) = &h.target_mac { div { dt { "MAC address" } dd { code.sg-id { (super::safe_text(mac, 17)) } } } }
                            @if let Some(vmid) = h.proxmox_vmid { div { dt { "Proxmox guest" } dd.sg-num { (vmid) } } }
                            div { dt { "Allowed" } dd {
                                @if h.allowed_permissions.is_empty() { "Nothing" }
                                @for (i, p) in h.allowed_permissions.iter().enumerate() { @if i > 0 { ", " } (permission_words(*p)) }
                            } }
                            div { dt { "Longest lease" } dd { (span(i64::from(h.max_lease_secs))) } }
                            div { dt { "Release" } dd { (if h.require_owner_release { "Only by you" } else { "By you, or when the lease ends" }) } }
                            @if !h.opt_in_reason.is_empty() { div { dt { "Why" } dd { (said(&h.opt_in_reason)) } } }
                        }
                        (switch(draw, "/actions/allowlist/toggle", &[("host_id", &h.host_id)], h.enabled, &format!("Allow actions on {}", h.host_id)))
                    }
                }
                @for p in &s.protected_hosts {
                    li.sg-host.sg-protected {
                        div.sg-host-head { h4 { (super::safe_text(p, 64)) } span.sg-pill { (PROTECTED) } }
                        (locked_switch("Allow actions on this machine"))
                        p.small { (line_mark(Tone::Info)) "SpudGuard's own machines, gateways and controllers are on the denylist, whatever the allowlist says." }
                    }
                }
            }
            (allowlist_form(draw, s))
        }
    }
}

fn allowlist_form(draw: Option<Draw<'_>>, s: &QuarantineDashboardSnapshot) -> Markup {
    let Some(d) = draw else {
        return html! { p.small { "Adding a machine needs a live admin unlock." } };
    };
    let hosts: Vec<(&str, &str)> = s.network_hosts.iter().map(|h| (h.id.as_str(), h.label.as_str())).collect();
    html! {
        details.sg-add id="add-allowlist" {
            summary { "Add host to allowlist" }
            (d.post("/actions/allowlist/save", html! {
                div.fields {
                    (d.field(&Field::text("al-host", "host_id", "Machine (as its sensor names it)", 64).required()))
                    @if hosts.is_empty() { p.small { "Add a network host first." } }
                    @else { (d.select("al-nh", "network_host_id", "Network host", &hosts, hosts.first().map_or("", |h| h.0))) }
                    (d.field(&Field::text("al-ip", "target_ip", "Its address", 45).help("Needed for a quarantine through OPNsense, pfSense, MikroTik, OpenWrt or Linux nftables.")))
                    (d.field(&Field::text("al-mac", "target_mac", "MAC address (optional, required for UniFi)", 17).help("Six pairs of hex digits, like 00:00:5e:00:53:01.")))
                    (d.field(&Field::text("al-vmid", "proxmox_vmid", "Proxmox guest id (optional, required for Proxmox VE)", 10)))
                    (d.field(&Field::number("al-lease", "max_lease_secs", "Longest lease", "seconds").value(Some("1800")).help("60 to 3600 seconds.")))
                    (d.field(&Field::text("al-why", "opt_in_reason", "Why (optional)", 160)))
                }
                fieldset.sg-perms {
                    legend { "Allowed" }
                    @for p in HostActionPermission::ALL {
                        @match d {
                            Draw::Form(_) => label.choice { input type="checkbox" name=(format!("perm_{}", p.code())) value="on"; (permission_words(p)) },
                            Draw::Preview => p.preview-label { (permission_words(p)) },
                        }
                    }
                }
                (d.check("require_owner_release", "Only I may release it", false))
                div.acts { (d.main_button("Add host to allowlist")) }
            }))
        }
    }
}

// ----------------------------------------------------------------------------- a lease's card

/// How a lease's state is said. Uses an explicit state mapping so a failed quarantine or an
/// unconfirmed state is never presented as a confirmed isolation.
pub fn lease_state(l: &QuarantineLeaseView, now: f64) -> (&'static str, Tone) {
    match l.state.as_str() {
        "released" | "emergency_released" => ("Released", Tone::Ok),
        "dry_run" => ("Learning Dry-Run", Tone::Info),
        "expired" => ("Expired", Tone::Unknown),
        "failed" => ("Isolation failed", Tone::Bad),
        "pending_release" => ("Release could not be confirmed", Tone::Warn),
        "pending_reconciliation" => ("Isolation could not be confirmed", Tone::Warn),
        "active" | "awaiting_release" | "repairing" if l.overdue(now) => ("Overdue \u{2014} still held", Tone::Bad),
        "repairing" => ("Repair in progress", Tone::Warn),
        "awaiting_release" => ("Awaiting Release", Tone::Warn),
        "active" => ("Quarantined", Tone::Bad),
        _ => ("Isolation status unknown", Tone::Unknown),
    }
}

/// The release button's words: conservative recovery wording when isolation or release was not confirmed.
pub fn release_label(l: &QuarantineLeaseView) -> &'static str {
    match l.state.as_str() {
        "pending_release" => "Retry release",
        "pending_reconciliation" => "Release if necessary",
        _ => "Release from Quarantine",
    }
}

/// One quarantine lease: what holds it, how long is left, Line 3's verdict and every confined
/// call it made, and the owner's buttons. `level` is the heading level of its machine's name
/// (3 in a card of its own section, 4 under a section's h3); the repair under it is one deeper.
pub fn lease_card(draw: Option<Draw<'_>>, l: &QuarantineLeaseView, hosts: &[NetworkHostConfig], now: f64) -> Markup {
    lease_card_at(draw, l, hosts, now, 4)
}

fn lease_card_at(
    draw: Option<Draw<'_>>,
    l: &QuarantineLeaseView,
    hosts: &[NetworkHostConfig],
    now: f64,
    level: u8,
) -> Markup {
    let (state, tone) = lease_state(l, now);
    let holds = l.holds(now);
    let host = hosts.iter().find(|h| h.id == l.network_host_id);
    let provider = kind_of_code(&l.provider_kind).map_or("Network host", kind_pill);
    let left = l.expires_at as f64 - now;
    let case_ok = crate::answers::is_case_id(&l.case_id);
    let repair_eligible = matches!(l.state.as_str(), "active" | "awaiting_release") && !l.overdue(now);
    let name = super::safe_text(&l.host_id, 64);
    html! {
        article.sg-quarantine-card id={ "lease-" (l.lease_id) } {
            div.sg-host-head {
                @if level == 3 { h3 { (name) } } @else { h4 { (name) } }
                (badge(tone, state))
            }
            dl.sg-facts {
                div { dt { "Network host" } dd { (host.map_or_else(|| super::safe_text(&l.network_host_id, 64), |h| super::safe_text(&h.label, 64))) " " span.sg-pill { (provider) } } }
                div { dt { "Time left" } dd.sg-num {
                    @if l.state == "failed" { "Isolation failed: no active quarantine was confirmed" }
                    @else if l.state == "pending_reconciliation" { "SpudGuard could not confirm whether the machine was isolated" }
                    @else if l.state == "pending_release" { "Release was asked for, but the network host has not confirmed it yet" }
                    @else if holds && left > 0.0 { (span(left as i64)) " of the lease" }
                    @else if holds && matches!(l.state.as_str(), "active" | "awaiting_release" | "repairing") { "Overdue by " (span(-left as i64)) ": release not confirmed" }
                    @else if holds { "Unknown state past lease time" }
                    @else if l.state == "dry_run" { "Simulated only: nothing was changed" }
                    @else { "Ended" }
                } }
                div { dt { "Lease" } dd { code.sg-id { (super::safe_text(&l.lease_id, 64)) } } }
                div { dt { "Playbook" } dd { code.sg-id { (super::safe_text(&l.playbook_id, 48)) } } }
                div { dt { "Why" } dd { code { (crate::bridges::code_or(Some(&l.reason_code), "not_given")) } } }
                @if let Some(ip) = &l.target_ip { div { dt { "Address" } dd { code.sg-id { (super::safe_text(ip, 45)) } } } }
                @if case_ok { div { dt { "Case" } dd { a href={ "/cases/" (l.case_id) } { "Open the case" } } } }
            }
            @if let Some(r) = &l.repair { (repair_view(draw, l, r, level + 1)) }
            @if holds {
                div.sg-row-actions {
                    (action_button(draw, "/actions/quarantine/release", &[("lease_id", &l.lease_id)], release_label(l), "sg-release"))
                    @if repair_eligible { (action_button(draw, "/actions/quarantine/repair", &[("lease_id", &l.lease_id)], "Ask Line 3 to Inspect/Repair", "sg-repair-action")) }
                }
            }
        }
    }
}

/// One turn's outcome as a chip: `OK`, `Refused` (the confinement said no) or `Failed`.
fn turn_chip(ok: bool, code: &str) -> Markup {
    let refused = code.contains("refused") || code.contains("denied") || code.contains("not_allowed");
    match (ok, refused) {
        (true, _) => badge(Tone::Ok, "OK"),
        (false, true) => badge(Tone::Warn, "Refused"),
        (false, false) => badge(Tone::Bad, "Failed"),
    }
}

fn repair_view(draw: Option<Draw<'_>>, l: &QuarantineLeaseView, r: &RepairSessionView, level: u8) -> Markup {
    let title = html! { "Line 3 \u{b7} " (super::safe_text(&r.provider_label, 64)) " \u{b7} " (crate::bridges::code_or(Some(&r.status), "not_known")) };
    html! {
        section.sg-repair aria-label="Line 3 repair" {
            @if level <= 4 { h4 { (title) } } @else { h5 { (title) } }
            p.sg-verdict { strong { "Verdict: " } (said(&r.summary)) }
            p { strong { "Why: " } (said(&r.why)) }
            p.small { (if r.recommend_release { "Line 3 says the machine may be released." } else { "Line 3 does not say the machine may be released yet." }) }
            ol.sg-transcript aria-label="Line 3's confined calls, in order" {
                @for t in &r.turns {
                    li.sg-turn-row {
                        div.sg-turn-head {
                            span.sg-turn aria-hidden="true" { (t.turn) }
                            strong.sg-turn-verb { (QuarantineToolVerb::parse(&t.verb).map_or_else(|| crate::bridges::code_or(Some(&t.verb), "unknown_verb"), |v| v.label().to_owned())) }
                            @if let Some(target) = &t.target { code.sg-id { (said(target)) } }
                            (turn_chip(t.ok, &t.code))
                        }
                        p.sg-turn-why { (said(&t.why)) }
                        @if !t.output_preview.is_empty() {
                            details.fold.sg-turn-output {
                                summary { "View output" }
                                pre.sg-preview { code { (said(&t.output_preview)) } }
                            }
                        }
                        @if let Some(undo) = &t.undo_snapshot_id {
                            div.sg-undo-row {
                                span.small { "Undo snapshot " code.sg-id { (super::safe_text(undo, 64)) } }
                                @if r.undo_snapshot_ids.contains(undo) && crate::bridges::is_action_id(undo) {
                                    (action_button(draw, "/actions/quarantine/undo", &[("lease_id", &l.lease_id), ("undo_id", undo)], "Undo Line 3 Change", "sg-undo"))
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------------- the Playbooks page

/// The action playbooks at the top of Playbooks: the mode in force, and each playbook with its
/// switch, its threshold, its steps and its Line 3 verbs.
pub fn action_playbooks_section(desk: Desk<'_>, snap: Result<&QuarantineDashboardSnapshot, &str>) -> Markup {
    let draw = desk.admin();
    html! {
        section.card.sg-action-playbooks id="action-playbooks" aria-labelledby="action-playbooks-h" {
            h2 id="action-playbooks-h" { "Action Playbooks (Quarantine & Line 3 Repair)" }
            @match snap {
                Err(code) => (unread(code)),
                Ok(s) => {
                    @let (words, tone) = mode_words(s.operating_mode, s.emergency_stop);
                    p { "Operating mode: " (badge(tone, words)) " \u{2014} " (mode_explanation(s.operating_mode)) " " a href=(SITE_MODE_ANCHOR) { "Change the mode" } }
                    @if let Some(Draw::Preview) = draw { (notice(Tone::Info, "A sample of the playbooks.", "Nothing here can be pressed.")) }
                    (desk.admin_note(ACTION_PLAYBOOKS_ANCHOR))
                    div.sg-playbook-grid {
                        @for p in &s.action_playbooks { (playbook(draw, p)) }
                    }
                }
            }
        }
    }
}

fn playbook(draw: Option<Draw<'_>>, p: &ActionPlaybook) -> Markup {
    html! {
        article.sg-playbook id={ "ap-" (p.id) } {
            div.sg-host-head { h3 { (super::safe_text(&p.name, 64)) } code.sg-id { (p.id) } }
            p { (super::safe_text(&p.summary, 240)) }
            (switch(draw, "/actions/playbook/toggle", &[("playbook_id", &p.id)], p.enabled, &format!("Enable {}", super::safe_text(&p.name, 64))))
            dl.sg-facts {
                div { dt { "Severity" } dd { (severity_words(p.min_severity)) " or higher" } }
                div { dt { "Corroborated signals" } dd.sg-num { (p.min_corroborated_signals) " or more" } }
                div { dt { "Positive attack confirmation" } dd { (if p.require_ai_or_high_confidence { "Required: a model confirmed it, or a high-confidence sensor" } else { "Not required" }) } }
                @if !p.trigger_tags.is_empty() {
                    div { dt { "Signs" } dd { @for (i, t) in p.trigger_tags.iter().enumerate() { @if i > 0 { ", " } code { (super::safe_text(t, 48)) } } } }
                }
                div { dt { "Lease" } dd.sg-num { (span(i64::from(p.default_lease_secs))) } }
            }
            ol.sg-steps aria-label="Steps" { @for s in &p.steps { li { (step_words(*s)) } } }
            details.sg-verbs {
                summary { "Line 3 tools (" (p.allowed_line3_verbs.len()) ")" }
                ul { @for v in &p.allowed_line3_verbs { li { code { (v.code()) } " \u{2014} " (v.label()) @if !v.is_read_only() { " (reversible repair, exact undo first)" } } } }
            }
        }
    }
}

// --------------------------------------------------------------------------- the Machines page

/// Each machine's quarantine and allowlist state on Machines.
pub fn machines_card(
    desk: Desk<'_>,
    snap: Result<&QuarantineDashboardSnapshot, &str>,
    names: &[String],
    now: f64,
) -> Markup {
    let draw = desk.admin();
    html! {
        section.card.sg-machine-actions id="machine-actions" aria-labelledby="machine-actions-h" {
            h2 id="machine-actions-h" { "Quarantine & actions by machine" }
            @match snap {
                Err(code) => (unread(code)),
                Ok(s) => {
                    @let rows = machine_rows(s, names);
                    @if rows.is_empty() { p { (line_mark(Tone::Info)) "No machine is known to Actions & Quarantine yet: every machine is watch-only." } }
                    @let holding = held(s, now);
                    @if desk.needs_hardware_key() && !holding.is_empty() {
                        (hardware_key_needed_note("Releasing a quarantined machine"))
                    }
                    ul.sg-host-list {
                        @for host in &rows {
                            @let lease = holding.iter().find(|l| &l.host_id == host);
                            @let allowed = s.allowlist_hosts.iter().find(|a| &a.host_id == host);
                            li.sg-host {
                                div.sg-host-head {
                                    h3 { (super::safe_text(host, 64)) }
                                    @if let Some(l) = lease {
                                        @let (l_state, l_tone) = lease_state(l, now);
                                        (badge(l_tone, l_state)) " "
                                        span.sg-pill.sg-num { @if l.overdue(now) { "Overdue" } @else { (span(l.expires_at - now as i64)) " left" } }
                                        " " a href={ (ACTIONS_PATH) "#lease-" (l.lease_id) } { "View lease" }
                                    }
                                    @else if s.protected_hosts.iter().any(|p| p == host) { span.sg-pill { (PROTECTED) } }
                                    @else if allowed.is_some_and(|a| a.enabled) { span.sg-pill { "Actions allowed" } }
                                    @else { span.sg-pill { "Watch-only" } }
                                }
                                @if let Some(l) = lease { (action_button(draw, "/actions/quarantine/release", &[("lease_id", &l.lease_id)], release_label(l), "sg-release")) }
                            }
                        }
                    }
                    p.small { a href=(ALLOWLIST_ANCHOR) { "Change which machines allow actions" } }
                }
            }
        }
    }
}

fn machine_rows(s: &QuarantineDashboardSnapshot, names: &[String]) -> Vec<String> {
    let mut rows: Vec<String> = Vec::new();
    let mut add = |h: &str| {
        if !h.is_empty() && !rows.iter().any(|r| r == h) {
            rows.push(h.to_owned());
        }
    };
    for l in s.active_leases.iter().chain(&s.recent_leases).filter(|l| l.state != "dry_run") {
        add(&l.host_id);
    }
    for a in &s.allowlist_hosts {
        add(&a.host_id);
    }
    for n in names {
        add(n);
    }
    for p in &s.protected_hosts {
        add(p);
    }
    rows.truncate(256);
    rows
}

/// Machines' allowlisted host, if any (for tests and callers).
pub fn allowed<'a>(s: &'a QuarantineDashboardSnapshot, host: &str) -> Option<&'a AllowedActionHost> {
    s.allowlist_hosts.iter().find(|a| a.host_id == host)
}

// ------------------------------------------------------------------- Needs you and a case page

/// The quarantine card on Needs you: every lease that holds a machine now, and the newest dry
/// runs. Nothing when there is none.
pub fn needs_card(desk: Desk<'_>, snap: &QuarantineDashboardSnapshot, now: f64) -> Markup {
    let draw = desk.admin();
    let holding = held(snap, now);
    let dry: Vec<&QuarantineLeaseView> = snap.recent_leases.iter().filter(|l| l.state == "dry_run").take(3).collect();
    if holding.is_empty() && dry.is_empty() {
        return html! {};
    }
    html! {
        section.card.sg-quarantine-needs id="quarantine-needs" aria-labelledby="quarantine-needs-h" {
            h2 id="quarantine-needs-h" { "Quarantine & Line 3 repair" }
            @if desk.needs_hardware_key() {
                (hardware_key_needed_note("Releasing a quarantine lease or undoing a Line 3 repair"))
            }
            (desk.admin_note("/needs-you"))
            @for l in holding.iter().chain(&dry) { (lease_card_at(draw, l, &snap.network_hosts, now, 3)) }
        }
    }
}

/// The quarantine card of one case: its leases, held or ended. Nothing when it has none.
pub fn case_card(desk: Desk<'_>, snap: &QuarantineDashboardSnapshot, case_id: &str, now: f64) -> Markup {
    let draw = desk.admin();
    let mine: Vec<&QuarantineLeaseView> =
        snap.active_leases.iter().chain(&snap.recent_leases).filter(|l| l.case_id == case_id).collect();
    if mine.is_empty() {
        return html! {};
    }
    html! {
        section.card.sg-quarantine-case id="case-quarantine" aria-labelledby="case-quarantine-h" {
            h2 id="case-quarantine-h" { "Live quarantine & Line 3 repair" }
            @if desk.needs_hardware_key() {
                (hardware_key_needed_note("Releasing a quarantine lease or undoing a Line 3 repair"))
            }
            (desk.admin_note(&format!("/cases/{case_id}")))
            @for l in mine { (lease_card_at(draw, l, &snap.network_hosts, now, 3)) }
        }
    }
}

// ------------------------------------------------------------------- the community share

/// What the community share's form was given, to draw again with its preview.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommunityAsked {
    /// The contribution kind's code.
    pub kind: String,
    /// The owner ruling's code.
    pub ruling: String,
    /// The note, as typed.
    pub note: String,
    /// The extra terms, as typed.
    pub terms: String,
}

/// The community share of a case page ("Prepare a case for sharing"): the form, and, once
/// built, the scrubbed preview, the checklist next to it and the files to keep, each download
/// bound to the exact bytes of this preview (`expected_sha256`, Wave 36A).
pub fn community_card(
    desk: Desk<'_>,
    case_id: &str,
    built: Option<(&CommunityAsked, &CommunityExportArtifact)>,
) -> Markup {
    let draw = desk.signed();
    let action = format!("/cases/{case_id}/community-export");
    let asked = built.map(|b| b.0.clone()).unwrap_or_default();
    let kind = if asked.kind.is_empty() { "false_positive" } else { asked.kind.as_str() };
    let ruling = if asked.ruling.is_empty() { "unruled" } else { asked.ruling.as_str() };
    html! {
        details.card.sg-community-card id="community-share" open[built.is_some()] {
            summary { h2 { (COMMUNITY_HEADING) } }
            p.lede { (COMMUNITY_LEAD) }
            p.small { (COMMUNITY_PROMISE) }
            p.small { "Build the preview here, read it, then paste it into the project's \u{201c}Share a Sanitized Case\u{201d} issue template on GitHub yourself. SpudGuard never posts anything." }
            (desk.signed_note(&format!("/cases/{case_id}")))
            p.small { a href=(COMMUNITY_BATCH_ANCHOR) { (COMMUNITY_BATCH_JUMP) } }
            @if let Some(d) = draw {
                (d.post(&action, html! {
                    div.fields {
                        (d.select("cs-kind", "contribution_kind", "Contribution type", &crate::bridges::COMMUNITY_CONTRIBUTION_KINDS, kind))
                        (d.select("cs-ruling", "owner_ruling", "Your ruling", &crate::bridges::COMMUNITY_OWNER_RULINGS, ruling))
                        (d.field(&Field::text("cs-note", "note", "A short note for the community (optional)", crate::bridges::MAX_COMMUNITY_NOTE_CHARS)))
                        (d.field(&Field::text("cs-terms", "extra_terms", "More private words to strip (optional, comma separated)", 512).help("Your site's name, a person's name, anything the scrub might not know.")))
                    }
                    (d.hidden("format", "preview"))
                    div.acts { (d.main_button("Build sanitized preview")) }
                }))
            }
            @if let Some((asked, a)) = built { (community_preview(draw, &action, asked, a)) }
        }
    }
}

/// The words of a redaction kind the scrub counted; its code when the console does not know it.
pub fn redaction_words(code: &str) -> String {
    match code {
        "ip" | "ipv4" | "ipv6" | "address" => "Addresses".to_owned(),
        "mac" => "MAC addresses".to_owned(),
        "host" | "hostname" | "host_name" => "Host names".to_owned(),
        "user" | "username" | "user_name" => "User names".to_owned(),
        "home" | "home_path" => "Home paths".to_owned(),
        "domain" | "private_domain" => "Private domains".to_owned(),
        "key" | "token" | "secret" | "key_or_token" => "Keys and tokens".to_owned(),
        "email" => "E-mail addresses".to_owned(),
        "term" | "extra_term" => "Your extra words".to_owned(),
        "known_name" => "Host and user names of the case".to_owned(),
        "site_term" => "Site names and your extra words".to_owned(),
        "long_hex" => "Long hex strings".to_owned(),
        "timestamp" => "Exact times".to_owned(),
        "link" => "Links made inactive".to_owned(),
        other => crate::bridges::code_or(Some(other), "other"),
    }
}

fn community_preview(
    draw: Option<Draw<'_>>,
    action: &str,
    asked: &CommunityAsked,
    a: &CommunityExportArtifact,
) -> Markup {
    let review = crate::bridges::community_review_sha256(a);
    let download = |format: &str, label: &str| {
        let fields = [
            ("contribution_kind", asked.kind.as_str()),
            ("owner_ruling", asked.ruling.as_str()),
            ("note", asked.note.as_str()),
            ("extra_terms", asked.terms.as_str()),
            ("format", format),
            ("expected_sha256", review.as_str()),
        ];
        action_button(draw, action, &fields, label, "sg-download")
    };
    html! {
        section.sg-community-preview id="community-preview" aria-labelledby="community-preview-h" {
            h3 id="community-preview-h" { "Sanitized preview" }
            p { (super::safe_text(&a.summary_line, 240)) }
            h4 { "What the scrub replaced" }
            p.sg-num { strong { (a.redaction_total) } (if a.redaction_total == 1 { " value replaced" } else { " values replaced" }) " \u{b7} bundle SHA-256 " code.sg-id { (a.bundle_sha256.get(..16).unwrap_or_default()) "\u{2026}" } }
            @if a.redaction_tallies.is_empty() {
                p.small { "The manager gave no breakdown by kind." }
            } @else {
                dl.sg-facts.sg-tallies {
                    @for (code, n) in a.redaction_tallies.iter().take(crate::bridges::MAX_COMMUNITY_TALLIES) {
                        div { dt { (redaction_words(code)) } dd.sg-num { (n) } }
                    }
                }
            }
            p.small { "These are the values the scrub recognised and replaced. Anything it did not recognise is still in the text." }
            label for="cs-markdown" { "Markdown for the issue template" }
            textarea.sg-copy id="cs-markdown" readonly rows="12" { (a.markdown) }
            label for="cs-json" { "JSON bundle" }
            textarea.sg-copy id="cs-json" readonly rows="12" { (a.json) }
            section.sg-share-check aria-labelledby="community-check-h" {
                h4 id="community-check-h" { "Before you share it" }
                p.small { (super::safe_text(&a.privacy_notice, 400)) }
                ul.sg-checklist { @for c in a.checklist.iter().take(12) { li { (super::safe_text(c, 200)) } } }
                div.sg-row-actions {
                    (download("json", "Download .json"))
                    (download("markdown", "Download .md"))
                }
                p.small { "Each download is the exact text above. If the case changed since, the download is refused: build the preview again." }
            }
            p.small { "On GitHub: open a new issue, choose \u{201c}Share a Sanitized Case\u{201d}, paste the Markdown, and attach the .json if you like." }
        }
    }
}

// ------------------------------------------------------------------- the community batch (38B)

/// What the batch form was given, to draw again with its preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunityBatchAsked {
    /// How many cases, as typed.
    pub limit: String,
    /// The filter's code.
    pub filter: String,
    /// The extra terms, as typed.
    pub terms: String,
}

impl Default for CommunityBatchAsked {
    fn default() -> Self {
        CommunityBatchAsked {
            limit: crate::bridges::DEFAULT_COMMUNITY_BATCH_CASES.to_string(),
            filter: "all".into(),
            terms: String::new(),
        }
    }
}

/// The batch export of the case list ("Batch export sanitized cases for sharing"): the form, and,
/// once built, what was scrubbed and left out, the first lines of the file, the checklist and
/// the download, bound to the exact bytes of this preview (`expected_sha256`).
pub fn community_batch_card(
    desk: Desk<'_>,
    built: Option<(&CommunityBatchAsked, &CommunityBatchExportArtifact)>,
) -> Markup {
    let draw = desk.signed();
    let asked = built.map(|b| b.0.clone()).unwrap_or_default();
    let filter = if crate::bridges::is_batch_filter(&asked.filter) { asked.filter.as_str() } else { "all" };
    html! {
        details.card.sg-community-card.sg-batch-card id="community-batch-share" open[built.is_some()] {
            summary { h2 { (COMMUNITY_BATCH_HEADING) } }
            p.lede { "Only when you want to share: one file of many sanitized cases, to read before you share it." }
            p.small { (COMMUNITY_BATCH_PROMISE) }
            (desk.signed_note("/case-list"))
            @if let Some(d) = draw {
                (d.post(crate::phone::COMMUNITY_BATCH_PATH, html! {
                    div.fields {
                        (d.field(&Field::number("cb-limit", "limit", "Number of cases", "cases").value(Some(&asked.limit)).help("1 to 5,000 cases, the newest first.")))
                        (d.select("cb-filter", "filter", "Which cases", &crate::bridges::COMMUNITY_BATCH_FILTERS, filter))
                        (d.field(&Field::text("cb-terms", "extra_terms", "Extra private words to strip (optional, comma separated)", 512).value((!asked.terms.is_empty()).then_some(asked.terms.as_str())).help("Your site's name, a person's name, anything the scrub might not know.")))
                    }
                    (d.hidden("format", "preview"))
                    div.acts { (d.main_button("Build sanitized batch preview")) }
                }))
            }
            @if let Some((asked, a)) = built { (community_batch_preview(draw, asked, a)) }
        }
    }
}

/// The page that follows a batch being built (Wave 39N): no form and no script; the page looks
/// again by itself (`<meta http-equiv="refresh">`), and a link does the same by hand.
pub fn community_batch_building(limit: u32, status_href: &str) -> Markup {
    html! {
        section.card.sg-community-card.sg-batch-card id="community-batch-building" aria-labelledby="community-batch-building-h" {
            h2 id="community-batch-building-h" { (COMMUNITY_BATCH_HEADING) }
            p.lede { "Building sanitized batch (up to " (super::charts::grouped(u64::from(limit))) " cases)\u{2026}" }
            p.small { "Every case is read, scrubbed and checked again before you see any of it. This page looks again by itself every few seconds; nothing is downloaded until you have read the preview." }
            p { a href=(status_href) { "Check progress" } }
            p.fine { a href="/case-list" { "Back to the cases" } }
        }
    }
}

/// What a page that follows a batch shows for a job that is not there for this sign-in: unknown,
/// past its time, or another sign-in's (one answer for all).
pub fn community_batch_job_gone() -> Markup {
    html! {
        (notice(Tone::Info, "This batch is not here.", "It may have been built more than 15 minutes ago, or from another sign-in. Build the preview again."))
        p.fine { a href=(COMMUNITY_BATCH_ANCHOR) { "Back to the cases" } }
    }
}

/// A file's size in words: bytes, KiB or MiB.
fn size_words(bytes: usize) -> String {
    match bytes {
        0..1_024 => format!("{bytes} bytes"),
        1_024..1_048_576 => format!("{:.1} KiB", bytes as f64 / 1_024.0),
        _ => format!("{:.1} MiB", bytes as f64 / 1_048_576.0),
    }
}

fn community_batch_preview(
    draw: Option<Draw<'_>>,
    asked: &CommunityBatchAsked,
    a: &CommunityBatchExportArtifact,
) -> Markup {
    let review = crate::bridges::community_batch_review_sha256(a);
    let fields = [
        ("limit", asked.limit.as_str()),
        ("filter", asked.filter.as_str()),
        ("extra_terms", asked.terms.as_str()),
        ("format", "jsonl"),
        ("expected_sha256", review.as_str()),
    ];
    let filter = crate::bridges::COMMUNITY_BATCH_FILTERS.iter().find(|(c, _)| *c == a.filter).map_or("", |(_, l)| *l);
    let plural = |n: usize, one: &'static str, many: &'static str| if n == 1 { one } else { many };
    let shown = a
        .preview_lines
        .iter()
        .take(crate::bridges::MAX_COMMUNITY_BATCH_PREVIEW_LINES)
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    html! {
        section.sg-community-preview id="community-batch-preview" aria-labelledby="community-batch-preview-h" {
            h3 id="community-batch-preview-h" { "Sanitized batch preview" }
            dl.sg-facts.sg-batch-counts {
                div { dt { "Cases in the file" } dd.sg-num { (a.case_count) } }
                div { dt { "Left out by the leak check" } dd.sg-num { (a.skipped_leak_count) } }
                div { dt { "Values replaced" } dd.sg-num { (a.scrub_total) } }
                div { dt { "Which cases" } dd { (filter) } }
                div { dt { "File size" } dd.sg-num { (size_words(a.byte_len)) } }
            }
            p.small { "Batch SHA-256 " code.sg-id { (a.batch_sha256.get(..16).unwrap_or_default()) "\u{2026}" } }
            @if a.skipped_leak_count > 0 {
                p.small { (a.skipped_leak_count) (plural(a.skipped_leak_count, " case was", " cases were")) " left out: the check still found something private in " (plural(a.skipped_leak_count, "it", "them")) ". Nothing of " (plural(a.skipped_leak_count, "it", "them")) " is in the file." }
            }
            h4 { "What the scrub replaced" }
            @if a.scrub_totals.is_empty() {
                p.small { "The manager gave no breakdown by kind." }
            } @else {
                dl.sg-facts.sg-tallies {
                    @for (code, n) in a.scrub_totals.iter().take(crate::bridges::MAX_COMMUNITY_TALLIES) {
                        div { dt { (redaction_words(code)) } dd.sg-num { (n) } }
                    }
                }
            }
            p.small { "These are the values the scrub recognised and replaced. Anything it did not recognise is still in the text." }
            label for="cb-sample" { "The first lines of the file: the header, then up to three sanitized cases" }
            textarea.sg-copy id="cb-sample" readonly rows="12" { (shown) }
            section.sg-share-check aria-labelledby="community-batch-check-h" {
                h4 id="community-batch-check-h" { "Before you share it" }
                p.small { "Read the sample above, and open the file and read more of it before you share it. Every line is one case; the first line says what the file is." }
                ul.sg-checklist {
                    li { "No real host names, domain names or site names remain" }
                    li { "No real IP addresses or MAC addresses remain" }
                    li { "No credentials, tokens, keys or home paths remain" }
                }
                div.sg-row-actions { (action_button(draw, crate::phone::COMMUNITY_BATCH_PATH, &fields, "Download .jsonl batch", "sg-download")) }
                p.small { "The download is the exact file this preview was built from. After 15 minutes, or from another sign-in, it is refused: build the preview again." }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::views::desk::{AdminLock, Looker};

    const NOW: f64 = 1_700_000_000.0;

    fn snap() -> QuarantineDashboardSnapshot {
        crate::demo::demo_snapshot(NOW as i64)
    }

    fn unlocked() -> Desk<'static> {
        Desk { who: Looker::Session("csrf-token"), lock: AdminLock::Unlocked }
    }

    fn locked() -> Desk<'static> {
        Desk { who: Looker::Session("csrf-token"), lock: AdminLock::Locked }
    }

    /// The console's hygiene: no script, no style, no inline handler, no plain-HTTP literal, no
    /// class named for a badge, and every switch a button with `aria-pressed`.
    pub(crate) fn hygienic(html: &str) {
        for never in ["<script", "<style", " style=", "onclick=", "http://", "\"badge\"", "badge ", "javascript:"] {
            assert!(!html.contains(never), "{never} in {html}");
        }
        for (at, _) in html.match_indices("<button class=\"sg-switch") {
            let tag = &html[at..at + html[at..].find('>').unwrap()];
            assert!(tag.contains("aria-pressed=\"true\"") || tag.contains("aria-pressed=\"false\""), "{tag}");
        }
    }

    #[test]
    fn the_switches_are_buttons_with_aria_pressed_and_forms_only_when_unlocked() {
        let on = switch(
            Some(Draw::Form("tok")),
            "/actions/playbook/toggle",
            &[("playbook_id", "p1")],
            true,
            "Playbook enabled",
        )
        .into_string();
        hygienic(&on);
        assert!(
            on.contains("method=\"post\" action=\"/actions/playbook/toggle\"")
                && on.contains("name=\"csrf\" value=\"tok\"")
        );
        assert!(
            on.contains("name=\"enabled\" value=\"false\"")
                && on.contains("aria-pressed=\"true\"")
                && on.contains(">ON<")
        );
        assert!(!on.contains("sg-switch-why"), "a switch that can be pressed gives no lock reason: {on}");
        let off = switch(Some(Draw::Form("tok")), "/a", &[], false, "x").into_string();
        assert!(
            off.contains("name=\"enabled\" value=\"true\"")
                && off.contains("aria-pressed=\"false\"")
                && off.contains(">OFF<")
        );
        // Wave 36A: a pill that cannot be pressed says why, under its label.
        for (draw, why) in [(None, UNLOCK_LOCK), (Some(Draw::Preview), SAMPLE_LOCK)] {
            let look = switch(draw, "/a", &[], true, "x").into_string();
            hygienic(&look);
            assert!(
                !look.contains("<form")
                    && !look.contains("<button")
                    && look.contains("data-on=\"true\" aria-disabled=\"true\""),
                "{look}"
            );
            assert!(look.contains(&format!("<span class=\"sg-switch-why\">{why}</span>")), "{look}");
        }
        assert!(locked_switch("x").into_string().contains(PROTECTED_LOCK));
        let bar = mode_bar(Some(Draw::Form("tok")), SiteOperatingMode::Learning).into_string();
        hygienic(&bar);
        assert_eq!(bar.matches("name=\"mode\"").count(), 3);
        assert!(
            bar.contains("value=\"learning\" aria-pressed=\"true\"")
                && bar.contains("value=\"live\" aria-pressed=\"false\"")
        );
        // One check mark, on the selected segment, drawn by the stylesheet: no character in it.
        assert_eq!(bar.matches("<span class=\"sg-mode-check\" aria-hidden=\"true\"></span>").count(), 1, "{bar}");
        assert!(
            bar.find("sg-mode-check").unwrap() > bar.find("value=\"learning\"").unwrap()
                && bar.find("sg-mode-check").unwrap() < bar.find("value=\"live\"").unwrap()
        );
    }

    #[test]
    fn the_settings_cards_show_everything_and_lock_protected_hosts() {
        let s = snap();
        for desk in [unlocked(), locked(), Desk::PREVIEW, Desk::OFF] {
            let mode = site_mode_card(desk, Ok(&s), NOW).into_string();
            let actions = actions_card(desk, Ok(&s), NOW).into_string();
            hygienic(&mode);
            hygienic(&actions);
            for words in ["Trial", "Learning", "Live", "circuit breaker", "Compare modes", EMERGENCY_STOP_ANCHOR] {
                assert!(mode.contains(words) || mode.to_lowercase().contains(&words.to_lowercase()), "{words}");
            }
            // The other two modes are folded under "Compare modes"; the active one is said once.
            let compare = &mode[mode.find("sg-mode-compare").unwrap()..];
            assert!(
                compare.contains("<dt>Trial</dt>")
                    && compare.contains("<dt>Live</dt>")
                    && !compare.contains("<dt>Learning</dt>"),
                "{compare}"
            );
            for words in [
                "UniFi",
                "Proxmox VE",
                "router.example.test:8443",
                "Test connection",
                "demo-sandbox",
                PROTECTED,
                "Release from Quarantine",
                "Undo Line 3 Change",
                "Ask Line 3 to Inspect/Repair",
                "Awaiting Release",
                "Learning Dry-Run",
                "Emergency stop",
                STOP_LABEL,
                "Allow actions on demo-sandbox",
                "Use UniFi gateway (sample)",
            ] {
                assert!(actions.contains(&maud::html! { (words) }.into_string()), "{words}");
            }
            assert!(actions.contains("id=\"allowlist\""));
            // Wave 36A: one emergency stop, on Actions & Quarantine and at its top; the Mode card
            // only links to it.
            assert_eq!(actions.matches("id=\"emergency-stop\"").count(), 1, "{actions}");
            assert!(actions.find("id=\"emergency-stop\"").unwrap() < actions.find("id=\"quarantine-leases\"").unwrap());
            assert!(
                !mode.contains("id=\"emergency-stop\"") && !mode.contains("action=\"/actions/emergency-stop\""),
                "{mode}"
            );
            let forms = desk == unlocked();
            assert_eq!(actions.contains("action=\"/actions/network-host/toggle\""), forms);
            assert_eq!(actions.contains("action=\"/actions/network-host/save\""), forms);
            assert_eq!(mode.contains("action=\"/actions/mode\""), forms);
            assert_eq!(actions.contains("action=\"/actions/emergency-stop\""), forms);
            // A protected machine's switch is never a form.
            let protected = &actions[actions.find("sg-protected").unwrap()..];
            assert!(
                protected[..protected.find("</li>").unwrap()]
                    .contains("<span class=\"sg-switch sg-switch-locked\" data-on=\"false\" aria-disabled=\"true\"")
            );
        }
        // Every network host kind can be chosen in the form.
        let actions = actions_card(unlocked(), Ok(&s), NOW).into_string();
        for k in NetworkHostKind::ALL {
            assert!(actions.contains(&format!("option value=\"{}\"", k.code())), "{k:?}");
        }
        assert!(actions.contains("type=\"password\""));
        assert!(unread("x y").into_string().contains("not_known"));
    }

    /// Wave 36A (Astra P1 #6): "Add network host" is blank and says `add`; each host has its own
    /// "Edit network host" that says `edit` with its fixed id, never draws its endpoint into a
    /// field, never its secret, and says a changed connection needs the credentials again.
    #[test]
    fn adding_and_editing_a_network_host_are_separate_forms() {
        let s = snap();
        let actions = actions_card(unlocked(), Ok(&s), NOW).into_string();
        let add = &actions[actions.find("id=\"add-network-host\"").expect("the add form")..];
        let add = &add[..add.find("</details>").unwrap()];
        assert!(
            add.contains("<input type=\"hidden\" name=\"action\" value=\"add\">")
                && add.contains(">Add network host</button>"),
            "{add}"
        );
        assert!(!add.contains("name=\"id\" value=\"") && !add.contains("value=\"edit\""), "a blank id: {add}");
        assert_eq!(actions.matches("<details class=\"sg-add\" id=\"edit-network-host-").count(), s.network_hosts.len());
        for h in &s.network_hosts {
            let at = actions.find(&format!("id=\"edit-network-host-{}\"", h.id)).expect("its edit form");
            let edit = &actions[at..at + actions[at..].find("</details>").unwrap()];
            assert!(edit.contains("<input type=\"hidden\" name=\"action\" value=\"edit\">"), "{edit}");
            assert!(edit.contains(&format!("<input type=\"hidden\" name=\"id\" value=\"{}\">", h.id)), "{edit}");
            assert!(
                !edit.contains(&format!("value=\"{}\"", h.endpoint)) && !edit.contains("name=\"secret\" value="),
                "{edit}"
            );
            assert!(
                edit.contains(&maud::html! { (EDIT_SECRET_HELP) }.into_string())
                    && edit.contains(">Save changes</button>"),
                "{edit}"
            );
            assert!(
                edit.contains(&format!("value=\"{}\"", maud::html! { (h.label) }.into_string())),
                "prefilled: {edit}"
            );
        }
        // Without a live unlock, neither form.
        let locked_actions = actions_card(locked(), Ok(&s), NOW).into_string();
        assert!(!locked_actions.contains("edit-network-host-") && !locked_actions.contains("value=\"add\""));
        // The allowlist form asks for a MAC, and says which providers need what.
        assert!(
            actions.contains("name=\"target_mac\"")
                && actions.contains("required for UniFi")
                && actions.contains("required for Proxmox VE")
        );
        assert!(actions.contains("00:00:5e:00:53:20"), "the allowlisted MAC is shown");
        // The repair-door setup guide is read-only, visible even when locked, and passes HTML hygiene.
        for rendered in [&actions, &locked_actions] {
            let at = rendered.find("id=\"repair-door-setup\"").expect("repair-door guide");
            let guide = &rendered[at..at + rendered[at..].find("</details>").unwrap()];
            hygienic(guide);
            assert!(!guide.contains("<form"), "guide must be read-only: {guide}");
            assert!(
                guide.contains("spudd repair-door")
                    && guide.contains("--allow-nft")
                    && guide.contains("host_local")
                    && guide.contains("spudguard-network-host probe")
            );
        }
    }

    /// The emergency stop (Wave 36A): one danger button while actions run; once stopped, the
    /// state, the releases not yet confirmed, a retry while any remain, and the way back.
    #[test]
    fn the_emergency_stop_says_what_it_does_and_what_is_still_pending() {
        let running = kill_switch(Some(Draw::Form("tok")), false, 2).into_string();
        hygienic(&running);
        assert!(
            running.contains(&format!(">{STOP_LABEL}</button>"))
                && running.contains("name=\"stop\" value=\"true\"")
                && running.contains("release the 2 machines"),
            "{running}"
        );
        assert!(!running.contains("Actions stopped") && !running.contains("Retry release"));
        let stopped = kill_switch(Some(Draw::Form("tok")), true, 2).into_string();
        hygienic(&stopped);
        assert!(
            stopped.contains("role=\"status\"")
                && stopped.contains("<strong>Actions stopped</strong> \u{b7} 2 releases pending"),
            "{stopped}"
        );
        assert!(
            stopped.contains(">Retry release</button>")
                && stopped.contains(">Turn the emergency stop off</button>")
                && !stopped.contains(STOP_LABEL),
            "{stopped}"
        );
        let done = kill_switch(Some(Draw::Form("tok")), true, 0).into_string();
        assert!(
            done.contains("<strong>Actions stopped</strong></p>")
                && !done.contains("Retry release")
                && done.contains("Turn the emergency stop off"),
            "{done}"
        );
        let one = kill_switch(None, true, 1).into_string();
        assert!(one.contains("1 release pending") && !one.contains("<form"), "{one}");
        // The Mode card's banner says the same, and leads to it.
        let mut s = snap();
        s.emergency_stop = true;
        let mode = site_mode_card(unlocked(), Ok(&s), NOW).into_string();
        assert!(
            mode.contains("sg-stop-banner")
                && mode.contains("Actions stopped")
                && mode.contains("1 release pending")
                && mode.contains(">Go to the emergency stop</a>"),
            "{mode}"
        );
    }

    /// Astra P1 #7: an overdue lease, or one whose release is pending or not reconciled, still
    /// holds its machine: it keeps its Release (a retry while pending), on every card.
    #[test]
    fn a_lease_not_confirmed_released_keeps_its_release() {
        let mut s = snap();
        let overdue = NOW + 99_999.0;
        let cards = |s: &QuarantineDashboardSnapshot, now: f64| {
            (
                actions_card(unlocked(), Ok(s), now).into_string(),
                needs_card(unlocked(), s, now).into_string(),
                machines_card(unlocked(), Ok(s), &[], now).into_string(),
            )
        };
        let (actions, needs, machines) = cards(&s, overdue);
        for page in [&actions, &needs] {
            assert!(
                page.contains("Overdue \u{2014} still held")
                    && page.contains("Overdue by ")
                    && page.contains(">Release from Quarantine</button>"),
                "{page}"
            );
        }
        assert!(
            machines.contains("Overdue \u{2014} still held")
                && machines.contains(">Overdue<")
                && machines.contains("#lease-")
                && machines.contains(">Release from Quarantine</button>"),
            "{machines}"
        );
        for (state, btn) in [("pending_release", "Retry release"), ("pending_reconciliation", "Release if necessary")] {
            s.active_leases[0].state = state.into();
            let (actions, needs, machines) = cards(&s, NOW);
            for page in [&actions, &needs, &machines] {
                assert!(page.contains(&format!(">{btn}</button>")), "{state}: {page}");
                assert!(
                    !page.contains("action=\"/actions/quarantine/repair\""),
                    "no repair while isolation/release is unconfirmed: {page}"
                );
            }
        }
        // Moved to the recent list but not confirmed: still held, once.
        let lease = s.active_leases.remove(0);
        s.recent_leases.insert(0, lease.clone());
        s.recent_leases.insert(1, lease);
        assert_eq!(held(&s, NOW).len(), 1);
        assert_eq!(needs_card(unlocked(), &s, NOW).into_string().matches(">Release if necessary</button>").count(), 1);
        // Confirmed released: no button.
        s.recent_leases[0].state = "released".into();
        s.recent_leases[1].state = "released".into();
        assert!(held(&s, NOW).is_empty());
        assert!(
            !actions_card(unlocked(), Ok(&s), NOW).into_string().contains("action=\"/actions/quarantine/release\"")
        );
    }

    #[test]
    fn the_playbooks_machines_needs_and_case_cards() {
        let s = snap();
        let pb = action_playbooks_section(unlocked(), Ok(&s)).into_string();
        hygienic(&pb);
        for id in [
            "quarantine_and_line3_inspect",
            "persistence_quarantine_and_repair",
            "lateral_movement_quarantine",
            "forensic_capture_only",
        ] {
            assert!(pb.contains(&format!("id=\"ap-{id}\"")), "{id}");
        }
        assert_eq!(pb.matches("action=\"/actions/playbook/toggle\"").count(), 4);
        for words in [
            "Learning \u{2014} Dry-Run",
            "Network-Host Quarantine",
            "Black-Box Capture",
            "Owner/TTL Release",
            "stop_and_disable_unit",
            "Corroborated signals",
            "Positive attack confirmation",
            "Line 3 tools (",
        ] {
            assert!(pb.contains(words), "{words}");
        }
        assert!(pb.contains("<span class=\"sg-switch-label\">Enable "), "{pb}");
        assert!(!pb.contains("Watch-only in v1.0.0"));
        let mut stopped = s.clone();
        stopped.emergency_stop = true;
        assert!(action_playbooks_section(Desk::PREVIEW, Ok(&stopped)).into_string().contains("Actions stopped"));

        let m = machines_card(unlocked(), Ok(&s), &["demo-nas".to_owned()], NOW).into_string();
        hygienic(&m);
        for words in [
            "Awaiting Release",
            "20 min left",
            "View lease",
            "demo-nas",
            "Watch-only",
            PROTECTED,
            "Release from Quarantine",
            ALLOWLIST_ANCHOR,
        ] {
            assert!(m.contains(&maud::html! { (words) }.into_string()), "{words}: {m}");
        }
        let needs = needs_card(locked(), &s, NOW).into_string();
        hygienic(&needs);
        assert!(needs.contains("Awaiting Release") && needs.contains("Learning Dry-Run") && !needs.contains("<form"));
        assert!(needs.contains("Unlock admin settings"));
        // Under the card's h2, each machine is an h3 and its repair an h4.
        assert!(needs.contains("<h3>demo-sandbox</h3>") && !needs.contains("<h4>demo-sandbox</h4>"), "{needs}");
        let case = case_card(unlocked(), &s, crate::demo::DEMO_CASE, NOW).into_string();
        for words in [
            "Line 3",
            "Stop and disable a unit",
            "undo-demo-0001",
            "action=\"/actions/quarantine/undo\"",
            "action=\"/actions/quarantine/release\"",
            "action=\"/actions/quarantine/repair\"",
        ] {
            assert!(case.contains(words), "{words}");
        }
        // The repair reads as a timeline: each call with its outcome chip, its output folded.
        assert!(
            case.contains("<ol class=\"sg-transcript\"")
                && case.contains("class=\"sg-turn-head\"")
                && case.contains(">View output<")
                && case.contains("class=\"sg-undo-row\""),
            "{case}"
        );
        assert_eq!(case_card(unlocked(), &s, "evt-other", NOW).into_string(), "");
        let mut quiet = s.clone();
        quiet.active_leases.clear();
        quiet.recent_leases.clear();
        assert_eq!(needs_card(unlocked(), &quiet, NOW).into_string(), "");
    }

    #[test]
    fn the_community_card_offers_its_form_to_a_session_and_its_preview_once_built() {
        let case = crate::demo::DEMO_CASE;
        let card =
            community_card(Desk { who: Looker::Session("tok"), lock: AdminLock::Locked }, case, None).into_string();
        hygienic(&card);
        assert!(
            card.contains(&maud::html! { (COMMUNITY_PROMISE) }.into_string())
                && card.contains(COMMUNITY_HEADING)
                && card.contains(COMMUNITY_LEAD)
        );
        assert!(!card.contains("100%"), "no promise the scrub cannot keep: {card}");
        assert!(
            card.contains(&format!("action=\"/cases/{case}/community-export\""))
                && card.contains(">Build sanitized preview</button>")
        );
        for (code, _) in crate::bridges::COMMUNITY_CONTRIBUTION_KINDS {
            assert!(card.contains(&format!("option value=\"{code}\"")));
        }
        let signed_out =
            community_card(Desk { who: Looker::SignedOut, lock: AdminLock::Locked }, case, None).into_string();
        assert!(!signed_out.contains("<form") && signed_out.contains("Sign in"));
        let asked = CommunityAsked {
            kind: "true_attack".into(),
            ruling: "suspicious".into(),
            note: "n".into(),
            terms: "t".into(),
        };
        let req = crate::bridges::CommunityExportRequest {
            case_id: case.into(),
            contribution_kind: "true_attack".into(),
            owner_ruling: "suspicious".into(),
            operator_context: None,
            extra_private_terms: vec![],
        };
        let a = crate::demo::community_artifact(&req).unwrap();
        let built =
            community_card(Desk { who: Looker::Session("tok"), lock: AdminLock::Locked }, case, Some((&asked, &a)))
                .into_string();
        hygienic(&built);
        for words in [
            "Sanitized preview",
            "values replaced",
            "What the scrub replaced",
            "Before you share it",
            "Download .json",
            "Download .md",
            "textarea class=\"sg-copy\" id=\"cs-markdown\" readonly",
            "Share a Sanitized Case",
            "value=\"markdown\"",
            "value=\"json\"",
        ] {
            assert!(built.contains(words), "{words}");
        }
        assert!(built.contains("<details class=\"card sg-community-card\" id=\"community-share\" open"));
        // Every tally the scrub gave, by its words, before the text; the checklist and the
        // downloads after it, each download bound to this preview's digest.
        let tallies = built.find("<dl class=\"sg-facts sg-tallies\">").expect("the tallies");
        for (code, n) in &a.redaction_tallies {
            assert!(
                built[tallies..].contains(&format!(
                    "<dt>{}</dt><dd class=\"sg-num\">{n}</dd>",
                    maud::html! { (redaction_words(code)) }.into_string()
                )),
                "{code}"
            );
        }
        let (text, check) =
            (built.find("id=\"cs-markdown\"").unwrap(), built.find("class=\"sg-share-check\"").unwrap());
        assert!(tallies < text && text < check && check < built.find("Download .json").unwrap(), "{built}");
        let review = crate::bridges::community_review_sha256(&a);
        assert_eq!(
            built.matches(&format!("<input type=\"hidden\" name=\"expected_sha256\" value=\"{review}\">")).count(),
            2,
            "{built}"
        );
    }

    #[test]
    fn small_words() {
        assert_eq!(
            (span(40), span(600), span(3600), span(3900), span(-5)),
            ("40 s".into(), "10 min".into(), "1 h".into(), "1 h 5 min".into(), "0 s".into())
        );
        assert_eq!(endpoint_shown("https://fw.example.test/api").0, "fw.example.test/api");
        assert_eq!(endpoint_shown("http://127.0.0.1:9000/q"), ("127.0.0.1:9000/q".into(), "loopback, plain"));
        assert_eq!(endpoint_shown("local").1, "on this machine");
        for a in AUTH_CHOICES {
            assert_eq!(auth_of_code(a.0).map(auth_code), Some(a.0));
        }
        let mut l = snap().active_leases.remove(0);
        assert_eq!(lease_state(&l, NOW).0, "Awaiting Release");
        assert_eq!(release_label(&l), "Release from Quarantine");
        // Past its time but not confirmed released: still held, and said so.
        assert_eq!(lease_state(&l, NOW + 99_999.0), ("Overdue \u{2014} still held", Tone::Bad));
        assert!(l.holds(NOW + 99_999.0) && l.overdue(NOW + 99_999.0) && !l.overdue(NOW));
        // A release time alone does not end it; the confirmed state does.
        l.released_at = Some(1);
        assert_eq!(lease_state(&l, NOW).0, "Awaiting Release");
        for (state, words) in [
            ("released", "Released"),
            ("emergency_released", "Released"),
            ("expired", "Expired"),
            ("dry_run", "Learning Dry-Run"),
            ("failed", "Isolation failed"),
        ] {
            l.state = state.into();
            assert_eq!(lease_state(&l, NOW + 99_999.0).0, words, "{state}");
            assert!(!l.holds(NOW), "{state}");
        }
        // A failed lease MUST NOT appear in held(), MUST say "Isolation failed", and MUST NOT render Release/Repair controls!
        let mut failed_snap = snap();
        failed_snap.active_leases.clear();
        let mut fl = snap().active_leases.remove(0);
        fl.state = "failed".into();
        failed_snap.recent_leases.push(fl.clone());
        assert!(held(&failed_snap, NOW).is_empty(), "failed lease must not count as held");
        let fl_html = lease_card(Some(Draw::Form("csrf")), &fl, &failed_snap.network_hosts, NOW).into_string();
        assert!(fl_html.contains("Isolation failed") && !fl_html.contains(">Quarantined<"));
        assert!(!fl_html.contains("/actions/quarantine/release") && !fl_html.contains("/actions/quarantine/repair"));

        for (state, words, btn) in [
            ("pending_release", "Release could not be confirmed", "Retry release"),
            ("pending_reconciliation", "Isolation could not be confirmed", "Release if necessary"),
        ] {
            l.state = state.into();
            assert_eq!((lease_state(&l, NOW + 99_999.0).0, release_label(&l)), (words, btn), "{state}");
            assert!(l.holds(NOW), "{state}");
        }
        // Unknown state past expiry must stay "Isolation status unknown", not "Overdue — still held".
        l.state = "future_unknown_state".into();
        assert_eq!(lease_state(&l, NOW + 99_999.0), ("Isolation status unknown", Tone::Unknown));
        // Overdue active lease must NOT offer Line 3 Repair (engine rejects expired repairs).
        l.state = "active".into();
        let overdue_html = lease_card(Some(Draw::Form("csrf")), &l, &snap().network_hosts, NOW + 99_999.0).into_string();
        assert!(overdue_html.contains("/actions/quarantine/release") && !overdue_html.contains("/actions/quarantine/repair"));
        // Provider guarantees match drivers.rs route-specific capabilities.
        assert!(provider_guarantees(NetworkHostKind::Mikrotik, "https://router.example/rest").contains("address-list timeout"));
        assert!(provider_guarantees(NetworkHostKind::Proxmox, "https://pve.example:8006/api2/json").contains("adds and verifies manager escape-hatch"));
        assert_eq!(
            (redaction_words("ip"), redaction_words("extra_term"), redaction_words("Weird Code!")),
            ("Addresses".into(), "Your extra words".into(), "other".into())
        );
        assert!(allowed(&snap(), "demo-sandbox").is_some());
    }
}
