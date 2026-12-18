//! Actions & Quarantine (Wave 35G): the forms and the page parts of the site's operating mode,
//! the emergency stop, the network hosts, the per-machine allowlist, the action playbooks, the
//! quarantine leases with Line 3's bounded repair, and a case's sanitized community share.
//!
//! Every form here needs a signed-in session of the last 14 days and its CSRF token (the guard
//! has checked `Host` and `Origin` already); every one but the community share needs a live admin
//! unlock as well, and is written in the audit before the bridge is asked. The community share
//! reads only: a signed-in session is enough. A console without the bridge offers none of it; a
//! form sent anyway is refused and nothing is asked. A secret typed for a network host is handed
//! to the bridge once and is never drawn, logged or audited; the console keeps only its digest
//! in the configuration it hands over.

use sha2::{Digest, Sha256};

use super::admin_forms::{Outcome, refuse_error, session, settle, store, unlocked};
use super::desk_forms::desk_of;
use super::*;
use crate::admin;
use crate::bridges::{
    AllowedActionHost, CommunityBatchExportArtifact, CommunityBatchExportRequest, CommunityExportArtifact, CommunityExportRequest, HostActionPermission, NetworkHostConfig, QuarantineActionsUiBridge, QuarantineDashboardSnapshot,
    SiteOperatingMode,
};
use crate::phone::{SignedIn, field};
use crate::views::desk::DeskRefusal;
use crate::views::quarantine::{self as q, ACTION_PLAYBOOKS_ANCHOR, ACTIONS_ANCHOR, ALLOWLIST_ANCHOR, NETWORK_HOSTS_ANCHOR, SITE_MODE_ANCHOR};

/// Line 3 asked to inspect or repair a quarantined machine: it takes Line 3's one place and its
/// longer time.
pub(super) const REPAIR_PATH: &str = "/actions/quarantine/repair";

/// The bridge, when it is wired and says it may be used now.
fn bridge(app: &App) -> Option<&Arc<dyn QuarantineActionsUiBridge>> {
    app.views.bridges.quarantine_actions.as_ref().filter(|b| b.enabled())
}

/// What the cards are drawn from: `None` on a console without the bridge.
fn snapshot(app: &App) -> Option<std::result::Result<QuarantineDashboardSnapshot, &'static str>> {
    bridge(app).map(|b| b.snapshot().map_err(|e| e.code()))
}

// ------------------------------------------------------------------------------- page parts

/// The site's operating mode above the monitoring switches on Settings.
pub(super) fn site_mode_part(app: &App, now: f64) -> Option<maud::Markup> {
    let snap = snapshot(app)?;
    Some(q::site_mode_card(desk_of(app, now), snap.as_ref().map_err(|c| *c), now))
}

/// The Actions & Quarantine category of Settings.
pub(super) fn actions_part(app: &App, now: f64) -> Option<maud::Markup> {
    let snap = snapshot(app)?;
    Some(q::actions_card(desk_of(app, now), snap.as_ref().map_err(|c| *c), now))
}

/// The action playbooks at the top of Playbooks.
pub(super) fn playbooks_part(app: &App, now: f64) -> Option<maud::Markup> {
    let snap = snapshot(app)?;
    Some(q::action_playbooks_section(desk_of(app, now), snap.as_ref().map_err(|c| *c)))
}

/// Each machine's quarantine and allowlist state on Machines.
pub(super) fn machines_part(app: &App, source: &dyn crate::live::LiveSource, now: f64) -> Option<maud::Markup> {
    let snap = snapshot(app)?;
    let names: Vec<String> = match source.site_machines() {
        crate::live::LiveReading::Available(list) => list.iter().filter_map(|m| crate::bridges::label(&m.agent_id)).collect(),
        _ => Vec::new(),
    };
    Some(q::machines_card(desk_of(app, now), snap.as_ref().map_err(|c| *c), &names, now))
}

/// The machines a quarantine lease still holds, with the lease's id and exact state badge, for the
/// headings of Machines (Wave 36A / Wave 57). Empty on a console without the bridge or when unreadable.
pub(super) fn quarantined_hosts(app: &App, now: f64) -> Vec<(String, String, &'static str, crate::logic::Tone)> {
    match snapshot(app) {
        Some(Ok(s)) => q::held(&s, now)
            .into_iter()
            .map(|l| {
                let (label, tone) = q::lease_state(l, now);
                (l.host_id.clone(), l.lease_id.clone(), label, tone)
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The quarantine card at the top of Needs you, when a machine is held or was simulated.
pub(super) fn needs_part(app: &App, now: f64) -> maud::Markup {
    match snapshot(app) {
        Some(Ok(s)) => q::needs_card(desk_of(app, now), &s, now),
        _ => maud::html! {},
    }
}

/// Whether a case page offers the community share.
fn community_offered(app: &App) -> bool {
    app.views.bridges.case_export.as_ref().is_some_and(|b| b.community_export_enabled())
}

/// What a case page gains: its quarantine card and the community share. In the demo the share's
/// preview is built from the sample bundle without being asked, as nothing can be pressed there.
pub(super) fn case_part(app: &App, case: &str, now: f64) -> maud::Markup {
    let desk = desk_of(app, now);
    let lease = match snapshot(app) {
        Some(Ok(s)) => q::case_card(desk, &s, case, now),
        _ => maud::html! {},
    };
    let sample = app.views.bridges.preview.then(|| {
        let asked = q::CommunityAsked { kind: "false_positive".into(), ruling: "safe_routine".into(), note: String::new(), terms: String::new() };
        let request = CommunityExportRequest { case_id: case.to_owned(), contribution_kind: asked.kind.clone(), owner_ruling: asked.ruling.clone(), operator_context: None, extra_private_terms: Vec::new() };
        let built = app.views.bridges.case_export.as_ref().and_then(|b| b.export_community_case(&request).ok()).filter(|a| crate::bridges::community_artifact_refusal(a).is_none());
        (asked, built)
    });
    let share = match (&sample, community_offered(app)) {
        (Some((asked, Some(a))), true) => q::community_card(desk, case, Some((asked, a))),
        (_, true) => q::community_card(desk, case, None),
        _ => maud::html! {},
    };
    maud::html! { (lease) (share) }
}

/// What the case list gains: the batch export of sanitized cases (Wave 38B), when the community
/// share is offered. In the demo its preview is built from the sample batch without being asked.
pub(super) fn case_list_part(app: &App, now: f64) -> maud::Markup {
    if !community_offered(app) {
        return maud::html! {};
    }
    let desk = desk_of(app, now);
    let sample = app.views.bridges.preview.then(|| {
        let asked = q::CommunityBatchAsked::default();
        let request = CommunityBatchExportRequest { limit: crate::bridges::DEFAULT_COMMUNITY_BATCH_CASES, filter: "all".into(), extra_private_terms: Vec::new() };
        let built = app.views.bridges.case_export.as_ref().and_then(|b| b.export_community_batch(&request).ok()).filter(|a| crate::bridges::community_batch_artifact_refusal(a).is_none());
        (asked, built)
    });
    match &sample {
        Some((asked, Some(a))) => q::community_batch_card(desk, Some((asked, a))),
        _ => q::community_batch_card(desk, None),
    }
}

// -------------------------------------------------------------------------------- the gate

fn refused(app: &App, r: DeskRefusal, back: &str, code: Option<&str>) -> Box<Response> {
    let body = maud::html! {
        (crate::views::desk::refusal(&r, back))
        @if let Some(code) = code { p.fine { "Code: " code { (crate::bridges::code_or(Some(code), "not_known")) } } }
    };
    Box::new(html_status(r.status(), phone_shell(app, "Not done", None, "settings", true, body)))
}

/// A machine that is protected infrastructure: never acted on, whatever was asked.
fn protected_refusal(app: &App, back: &str) -> Box<Response> {
    let body = maud::html! {
        (crate::views::notice(crate::logic::Tone::Bad, q::PROTECTED, "SpudGuard's own machines, gateways and controllers are on the denylist. Nothing was asked."))
        p.fine { a href=(back) { "Back" } }
    };
    Box::new(html_status(403, phone_shell(app, "Not done", None, "settings", true, body)))
}

fn done(app: &App, title: &str, nav: &'static str, body: maud::Markup) -> Response {
    Html(phone_shell(app, title, None, nav, true, body)).into_response()
}

/// A signed-in session whose admin settings are unlocked now, on a console with the bridge.
fn admin_gate<'a>(
    app: &'a App,
    si: &SignInApp,
    form: &[(String, String)],
    keys: &[&str],
    back: &str,
) -> Outcome<(&'a SignedIn, &'a Arc<dyn QuarantineActionsUiBridge>, admin::AdminAuth)> {
    let s = session(app, form, keys)?;
    super::admin_forms::desk(app, si)?;
    let auth = unlocked(app, si, s)?;
    let b = bridge(app).ok_or_else(|| refused(app, DeskRefusal::NotOffered, back, None))?;
    Ok((s, b, auth))
}

/// Enforce `require_hardware_key_for_live_quarantine`: refuses plain password/TOTP/software-SSH
/// unlocks when configured, requiring WebAuthn (`Method::WebAuthn`) or a touched FIDO `sk-` key.
fn require_hardware_if_set(app: &App, si: &SignInApp, auth: &admin::AdminAuth) -> Outcome<()> {
    if si.admin.as_ref().is_some_and(|d| d.settings.require_hardware_key_for_live_quarantine)
        && !auth.is_hardware_backed()
    {
        return Err(super::admin_forms::refuse(app, crate::views::admin::AdminRefusal::HardwareKeyRequired));
    }
    Ok(())
}

/// Write in the audit what an unlocked session is about to do. Refused when it is not unlocked.
fn audit(app: &App, si: &SignInApp, s: &SignedIn, kind: &str, what: Vec<(&str, spud_proto::Value)>) -> Outcome<admin::AdminAuth> {
    let mut store = store(app, si)?;
    admin::authorize(&mut store, s, kind, what).map_err(|e| refuse_error(app, e))
}

fn bad(app: &App, back: &str) -> Box<Response> {
    refused(app, DeskRefusal::BadValue, back, None)
}

fn bad_code(app: &App, back: &str, code: &str) -> Box<Response> {
    refused(app, DeskRefusal::BadValue, back, Some(code))
}

/// What the cards are drawn from, or a refusal: a form whose checks need it (the protected hosts,
/// the kept configuration) never falls back to an empty one (Wave 36A, Astra P1 #2).
fn snapshot_or_refuse(app: &App, b: &Arc<dyn QuarantineActionsUiBridge>, back: &str) -> Outcome<QuarantineDashboardSnapshot> {
    b.snapshot().map_err(|e| refused(app, DeskRefusal::ProtectionUnknown, back, Some(e.code())))
}

fn failed<'a>(app: &'a App, back: &str) -> impl Fn(crate::bridges::BridgeError) -> Box<Response> + 'a {
    let back = back.to_owned();
    move |e| refused(app, DeskRefusal::Refused(crate::bridges::code_or(Some(e.code()), "not_known")), &back, None)
}

/// `true` or `false`, and nothing else.
fn flag(form: &[(String, String)], key: &str) -> Option<bool> {
    match field(form, key)? {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// A network host's id: `[a-z0-9][a-z0-9_-]{0,47}`.
fn is_network_host_id(id: &str) -> bool {
    (1..=48).contains(&id.len())
        && id.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A machine's id as the allowlist takes it: `[a-z0-9][a-z0-9._-]{0,63}`.
fn is_machine_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether `host` is protected: on the snapshot's list, or one of SpudGuard's own names.
fn is_protected(s: Option<&QuarantineDashboardSnapshot>, host: &str, ip: Option<std::net::IpAddr>, vmid: Option<u32>) -> bool {
    s.is_some_and(|s| s.protected_hosts.iter().any(|p| p.trim().eq_ignore_ascii_case(host)))
        || spud_response::allowlist::ProtectedInfrastructure::default().is_protected(host, ip, vmid).is_some()
}

/// Where a lease's buttons come back to: its case's card, else Actions & Quarantine.
fn lease_back(b: &Arc<dyn QuarantineActionsUiBridge>, lease_id: &str) -> String {
    let case = b.snapshot().ok().and_then(|s| s.active_leases.iter().chain(&s.recent_leases).find(|l| l.lease_id == lease_id).map(|l| l.case_id.clone()));
    match case.filter(|c| crate::answers::is_case_id(c)) {
        Some(case) => format!("/cases/{case}#case-quarantine"),
        None => ACTIONS_ANCHOR.to_owned(),
    }
}

// -------------------------------------------------------------------------------- the forms

fn post_mode(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        let (s, b, auth) = admin_gate(app, si, form, &["mode"], SITE_MODE_ANCHOR)?;
        let mode = field(form, "mode").and_then(SiteOperatingMode::parse).ok_or_else(|| bad(app, SITE_MODE_ANCHOR))?;
        if mode == SiteOperatingMode::Live {
            require_hardware_if_set(app, si, &auth)?;
        }
        audit(app, si, s, "admin_site_operating_mode", vec![("mode", spud_proto::Value::from(mode.code()))])?;
        b.set_operating_mode(mode, &s.actor).map_err(failed(app, SITE_MODE_ANCHOR))?;
        Ok(see_other(SITE_MODE_ANCHOR, None))
    })())
}

fn post_emergency_stop(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        let (s, b, _) = admin_gate(app, si, form, &["stop"], ACTIONS_ANCHOR)?;
        let stop = flag(form, "stop").ok_or_else(|| bad(app, ACTIONS_ANCHOR))?;
        audit(app, si, s, "admin_emergency_stop", vec![("stop", spud_proto::Value::from(stop))])?;
        let released = b.set_emergency_stop(stop, &s.actor).map_err(failed(app, q::EMERGENCY_STOP_ANCHOR))?;
        // What still holds a machine afterwards, as the bridge says now: a release asked for is not
        // a release confirmed. Not known when it cannot be read.
        let now = (app.api.clock)();
        let pending = b.snapshot().ok().map(|snap| q::held(&snap, now).len());
        let body = maud::html! {
            @if stop {
                (crate::views::notice(crate::logic::Tone::Bad, "Actions stopped.", "No action playbook acts until the emergency stop is turned off."))
                p { "Release was asked for " (released.len()) (if released.len() == 1 { " machine." } else { " machines." }) }
                @match pending {
                    Some(0) => p { (crate::views::line_mark(crate::logic::Tone::Ok)) "No machine is held now." },
                    Some(n) => p { (crate::views::line_mark(crate::logic::Tone::Warn)) strong { (n) (if n == 1 { " release pending" } else { " releases pending" }) } ": not confirmed by the network host yet. Retry it from the emergency stop." },
                    None => p { (crate::views::line_mark(crate::logic::Tone::Unknown)) "Whether every release was confirmed could not be read." },
                }
            } @else {
                (crate::views::notice(crate::logic::Tone::Ok, "The emergency stop is off.", "Action playbooks follow the operating mode again."))
            }
            p.fine { a href=(q::EMERGENCY_STOP_ANCHOR) { "Back to the emergency stop" } }
        };
        Ok(done(app, "Emergency stop", "settings", body))
    })())
}

const NETWORK_HOST_KEYS: [&str; 11] = ["action", "id", "label", "kind", "endpoint", "auth", "secret", "site_or_node", "quarantine_vlan_or_group", "default_lease_secs", "tls_pin_sha256"];

/// An optional text field: `None` when empty.
fn optional(form: &[(String, String)], key: &str) -> Option<String> {
    field(form, key).map(str::trim).filter(|v| !v.is_empty()).map(str::to_owned)
}

/// Whether an edit changes the connection the kept credentials were given for: its endpoint,
/// kind, sign-in method or TLS pin (a pin cleared counts). Then they never follow it.
pub(super) fn connection_changed(kept: &NetworkHostConfig, host: &NetworkHostConfig) -> bool {
    kept.endpoint != host.endpoint || kept.kind != host.kind || kept.auth != host.auth || kept.tls_pin_sha256 != host.tls_pin_sha256
}

/// `action=add` (a new id, never an existing host's) or `action=edit` (an existing host, its own
/// form). An edit keeps the kept secret's digest only while the connection stays the same; a
/// changed endpoint, kind, sign-in method or TLS pin needs the credentials typed again (Wave 36A,
/// Astra P1 #6).
fn post_network_host_save(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    let back = NETWORK_HOSTS_ANCHOR;
    settle((|| {
        let (s, b, _) = admin_gate(app, si, form, &NETWORK_HOST_KEYS, back)?;
        let editing = match field(form, "action") {
            Some("add") => false,
            Some("edit") => true,
            _ => return Err(bad(app, back)),
        };
        let id = field(form, "id").map(str::trim).filter(|i| is_network_host_id(i)).ok_or_else(|| bad(app, back))?;
        let kind = field(form, "kind").and_then(crate::bridges::NetworkHostKind::parse).ok_or_else(|| bad(app, back))?;
        let auth = field(form, "auth").and_then(q::auth_of_code).ok_or_else(|| bad(app, back))?;
        let label = field(form, "label").map(str::trim).filter(|l| !l.is_empty() && l.chars().count() <= 64).ok_or_else(|| bad(app, back))?;
        let typed_endpoint = field(form, "endpoint").map(str::trim).filter(|e| !e.is_empty());
        let lease = field(form, "default_lease_secs").filter(|n| crate::changes::is_number_code(n)).and_then(|n| n.parse::<u32>().ok()).ok_or_else(|| bad(app, back))?;
        let secret = field(form, "secret").filter(|v| !v.is_empty());
        if secret.is_some_and(|v| v.len() > 512 || v.chars().any(char::is_control)) {
            return Err(bad(app, back));
        }
        // What is kept for this id decides add or edit: it must be read, never guessed.
        let snap = snapshot_or_refuse(app, b, back)?;
        let kept = snap.network_hosts.into_iter().find(|h| h.id == id);
        let kept = match (editing, kept) {
            (false, Some(_)) => return Err(bad_code(app, back, "network_host_exists")),
            (true, None) => return Err(bad_code(app, back, "network_host_not_found")),
            (_, kept) => kept,
        };
        // An edit may leave the endpoint empty to keep it; an add may not.
        let endpoint = match (typed_endpoint, &kept) {
            (Some(e), _) => e.to_owned(),
            (None, Some(k)) => k.endpoint.clone(),
            (None, None) => return Err(bad(app, back)),
        };
        let mut host = NetworkHostConfig {
            id: id.to_owned(),
            label: label.to_owned(),
            kind,
            endpoint,
            auth,
            secret_sha256: None,
            site_or_node: optional(form, "site_or_node"),
            quarantine_vlan_or_group: optional(form, "quarantine_vlan_or_group"),
            default_lease_secs: lease,
            // The management escape hatch is never the form's to turn off.
            keep_manager_access: true,
            tls_pin_sha256: optional(form, "tls_pin_sha256").map(|p| p.to_ascii_lowercase()),
            // A new host starts switched off: the owner turns it on in the list.
            enabled: kept.as_ref().is_some_and(|k| k.enabled),
        };
        // The console hands over the digest of the secret, never keeps the secret. The digest kept
        // for this id stays only on an edit that leaves the connection as it was.
        host.secret_sha256 = match (secret, auth, &kept) {
            (_, crate::bridges::NetworkHostAuth::None, _) => None,
            (Some(v), _, _) => Some(hex::encode(Sha256::digest(v.as_bytes()))),
            (None, _, Some(k)) if connection_changed(k, &host) => return Err(refused(app, DeskRefusal::NewConnectionSecret, back, None)),
            (None, _, Some(k)) => k.secret_sha256.clone(),
            (None, _, None) => None,
        };
        host.validate().map_err(|code| bad_code(app, back, code))?;
        audit(
            app,
            si,
            s,
            "admin_network_host_save",
            vec![
                ("id", spud_proto::Value::from(id)),
                ("kind", spud_proto::Value::from(kind.code())),
                ("action", spud_proto::Value::from(if editing { "edit" } else { "add" })),
                ("secret_typed", spud_proto::Value::from(secret.is_some())),
            ],
        )?;
        b.upsert_network_host(host, secret, &s.actor).map_err(failed(app, back))?;
        Ok(see_other(back, None))
    })())
}

fn post_network_host_toggle(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    let back = NETWORK_HOSTS_ANCHOR;
    settle((|| {
        let (s, b, _) = admin_gate(app, si, form, &["id", "enabled"], back)?;
        let id = field(form, "id").filter(|i| is_network_host_id(i)).ok_or_else(|| bad(app, back))?;
        let enabled = flag(form, "enabled").ok_or_else(|| bad(app, back))?;
        audit(app, si, s, "admin_network_host_toggle", vec![("id", spud_proto::Value::from(id)), ("enabled", spud_proto::Value::from(enabled))])?;
        b.toggle_network_host(id, enabled, &s.actor).map_err(failed(app, back))?;
        Ok(see_other(back, None))
    })())
}

fn post_network_host_test(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    let back = NETWORK_HOSTS_ANCHOR;
    settle((|| {
        let (s, b, _) = admin_gate(app, si, form, &["id"], back)?;
        let id = field(form, "id").filter(|i| is_network_host_id(i)).ok_or_else(|| bad(app, back))?;
        si.desk_limits.quarantine.take((app.api.clock)()).map_err(|wait| {
            let mut res = refused(app, DeskRefusal::TooSoon, back, None);
            res.headers_mut().insert(axum::http::header::RETRY_AFTER, HeaderValue::from(wait));
            res
        })?;
        audit(app, si, s, "admin_network_host_test", vec![("id", spud_proto::Value::from(id))])?;
        let outcome = b.test_network_host(id, &s.actor).map_err(failed(app, back))?;
        let body = maud::html! {
            (crate::views::notice(crate::logic::Tone::Info, "Connection tested.", "One request that changes nothing was sent to the network host."))
            p { "Network host " code { (id) } ": " code { (crate::bridges::code_or(Some(&outcome), "not_known")) } }
            p.fine { a href=(back) { "Back to the network hosts" } }
        };
        Ok(done(app, "Connection test", "settings", body))
    })())
}

/// One checkbox per permission: `perm_<code>=on`. The form parser refuses a
/// repeated field name, so the permissions cannot share one name. With its CSRF token the form
/// carries up to 14 fields: it is one of [`crate::phone::WIDE_FORM_PATHS`].
const ALLOWLIST_KEYS: [&str; 13] = [
    "host_id",
    "network_host_id",
    "target_ip",
    "target_mac",
    "proxmox_vmid",
    "max_lease_secs",
    "opt_in_reason",
    "require_owner_release",
    "perm_quarantine",
    "perm_collect_evidence",
    "perm_line3_quarantine_inspect",
    "perm_line3_quarantine_repair",
    "perm_block_remote_ip",
];

fn post_allowlist_save(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    let back = ALLOWLIST_ANCHOR;
    settle((|| {
        let (s, b, auth) = admin_gate(app, si, form, &ALLOWLIST_KEYS, back)?;
        require_hardware_if_set(app, si, &auth)?;
        let host_id = field(form, "host_id").map(|h| h.trim().to_ascii_lowercase()).filter(|h| is_machine_id(h)).ok_or_else(|| bad(app, back))?;
        let network_host_id = field(form, "network_host_id").filter(|i| is_network_host_id(i)).ok_or_else(|| bad(app, back))?;
        let target_ip = optional(form, "target_ip");
        let ip = match &target_ip {
            Some(ip) => Some(ip.parse::<std::net::IpAddr>().map_err(|_| bad_code(app, back, "target_ip_invalid"))?),
            None => None,
        };
        let proxmox_vmid = match optional(form, "proxmox_vmid") {
            Some(v) => Some(v.parse::<u32>().map_err(|_| bad_code(app, back, "proxmox_vmid_invalid"))?),
            None => None,
        };
        let target_mac = match optional(form, "target_mac") {
            Some(m) => Some(mac_of(&m).ok_or_else(|| bad_code(app, back, "target_mac_invalid"))?),
            None => None,
        };
        let max_lease_secs = field(form, "max_lease_secs").filter(|n| crate::changes::is_number_code(n)).and_then(|n| n.parse::<u32>().ok()).ok_or_else(|| bad(app, back))?;
        let mut perms = Vec::new();
        for p in HostActionPermission::ALL {
            match field(form, &format!("perm_{}", p.code())) {
                None => {}
                Some("on") => perms.push(p),
                Some(_) => return Err(bad(app, back)),
            }
        }
        let require_owner_release = match field(form, "require_owner_release") {
            None => false,
            Some("on") => true,
            Some(_) => return Err(bad(app, back)),
        };
        // Never an empty protected list in place of one that could not be read.
        let snap = snapshot_or_refuse(app, b, back)?;
        if is_protected(Some(&snap), &host_id, ip, proxmox_vmid) {
            return Err(protected_refusal(app, back));
        }
        let Some(provider) = snap.network_hosts.iter().find(|n| n.id == network_host_id) else {
            return Err(bad_code(app, back, "network_host_not_found"));
        };
        // What the provider needs to isolate this machine (Wave 36A, Astra P2 #1).
        if perms.contains(&HostActionPermission::Quarantine)
            && let Some(code) = provider_target_missing(provider.kind, target_ip.is_some(), target_mac.is_some(), proxmox_vmid.is_some())
        {
            return Err(bad_code(app, back, code));
        }
        let kept = snap.allowlist_hosts.iter().find(|h| h.host_id == host_id);
        let host = AllowedActionHost {
            host_id: host_id.clone(),
            network_host_id: network_host_id.to_owned(),
            target_ip,
            target_mac,
            proxmox_vmid,
            proxmox_node: kept.and_then(|k| k.proxmox_node.clone()),
            allowed_permissions: perms,
            max_lease_secs,
            require_owner_release,
            opt_in_reason: field(form, "opt_in_reason").map(str::trim).unwrap_or_default().to_owned(),
            // A new entry starts switched off: the owner turns it on in the list.
            enabled: kept.is_some_and(|k| k.enabled),
        };
        host.validate().map_err(|code| bad_code(app, back, code))?;
        audit(app, si, s, "admin_allowlist_save", vec![("host_id", spud_proto::Value::from(host_id.as_str())), ("network_host_id", spud_proto::Value::from(network_host_id))])?;
        b.upsert_allowlist_host(host, &s.actor).map_err(failed(app, back))?;
        Ok(see_other(back, None))
    })())
}

/// A MAC address as typed, in the canonical form the allowlist keeps (`aa:bb:cc:dd:ee:ff`, lowercase,
/// `-` taken for `:`): never all-zero, broadcast or multicast. `None` for anything else.
pub(super) fn mac_of(typed: &str) -> Option<String> {
    let mac = typed.trim().to_ascii_lowercase().replace('-', ":");
    let octets: Vec<u8> = mac.split(':').map(|p| if p.len() == 2 { u8::from_str_radix(p, 16).ok() } else { None }).collect::<Option<Vec<u8>>>()?;
    let unicast = octets.first().is_some_and(|first| first & 1 == 0);
    (octets.len() == 6 && unicast && octets.iter().any(|o| *o != 0)).then_some(mac)
}

/// The target a provider needs to isolate a machine, when it is missing: a MAC for UniFi, a guest
/// id for Proxmox VE, an address for the firewalls, routers and nftables, an address or a MAC
/// for a signed webhook. `None` when it is there.
pub(super) fn provider_target_missing(kind: crate::bridges::NetworkHostKind, ip: bool, mac: bool, vmid: bool) -> Option<&'static str> {
    use crate::bridges::NetworkHostKind as K;
    match kind {
        K::Unifi if !mac => Some("target_mac_required_for_unifi"),
        K::Proxmox if !vmid => Some("proxmox_vmid_required_for_proxmox"),
        K::Opnsense | K::Pfsense | K::Mikrotik | K::Openwrt | K::LinuxNftables if !ip => Some("target_ip_required"),
        K::Webhook if !ip && !mac => Some("target_ip_or_mac_required"),
        _ => None,
    }
}

fn post_allowlist_toggle(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    let back = ALLOWLIST_ANCHOR;
    settle((|| {
        let (s, b, auth) = admin_gate(app, si, form, &["host_id", "enabled"], back)?;
        require_hardware_if_set(app, si, &auth)?;
        let host_id = field(form, "host_id").filter(|h| is_machine_id(h)).ok_or_else(|| bad(app, back))?;
        let enabled = flag(form, "enabled").ok_or_else(|| bad(app, back))?;
        let snap = snapshot_or_refuse(app, b, back)?;
        if is_protected(Some(&snap), host_id, None, None) {
            return Err(protected_refusal(app, back));
        }
        audit(app, si, s, "admin_allowlist_toggle", vec![("host_id", spud_proto::Value::from(host_id)), ("enabled", spud_proto::Value::from(enabled))])?;
        b.toggle_allowlist_host(host_id, enabled, &s.actor).map_err(failed(app, back))?;
        Ok(see_other(back, None))
    })())
}

fn post_playbook_toggle(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    let back = ACTION_PLAYBOOKS_ANCHOR;
    settle((|| {
        let (s, b, _) = admin_gate(app, si, form, &["playbook_id", "enabled"], back)?;
        let id = field(form, "playbook_id").filter(|i| is_network_host_id(i)).ok_or_else(|| bad(app, back))?;
        let enabled = flag(form, "enabled").ok_or_else(|| bad(app, back))?;
        audit(app, si, s, "admin_action_playbook_toggle", vec![("playbook_id", spud_proto::Value::from(id)), ("enabled", spud_proto::Value::from(enabled))])?;
        b.toggle_action_playbook(id, enabled, &s.actor).map_err(failed(app, back))?;
        Ok(see_other(back, None))
    })())
}

fn post_release(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        let (s, b, auth) = admin_gate(app, si, form, &["lease_id"], ACTIONS_ANCHOR)?;
        require_hardware_if_set(app, si, &auth)?;
        let lease = field(form, "lease_id").filter(|l| crate::bridges::is_action_id(l)).ok_or_else(|| bad(app, ACTIONS_ANCHOR))?;
        let back = lease_back(b, lease);
        audit(app, si, s, "admin_quarantine_release", vec![("lease_id", spud_proto::Value::from(lease))])?;
        b.release_quarantine(lease, &s.actor).map_err(failed(app, &back))?;
        Ok(see_other(&back, None))
    })())
}

fn post_undo(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        let (s, b, auth) = admin_gate(app, si, form, &["lease_id", "undo_id"], ACTIONS_ANCHOR)?;
        require_hardware_if_set(app, si, &auth)?;
        let lease = field(form, "lease_id").filter(|l| crate::bridges::is_action_id(l)).ok_or_else(|| bad(app, ACTIONS_ANCHOR))?;
        let undo = field(form, "undo_id").filter(|u| crate::bridges::is_action_id(u)).ok_or_else(|| bad(app, ACTIONS_ANCHOR))?;
        let back = lease_back(b, lease);
        audit(app, si, s, "admin_quarantine_undo", vec![("lease_id", spud_proto::Value::from(lease)), ("undo_id", spud_proto::Value::from(undo))])?;
        let outcome = b.undo_repair(lease, undo, &s.actor).map_err(failed(app, &back))?;
        // Success is said only for an outcome that confirms the restore (Wave 36A, Astra P1 #7).
        let body = maud::html! {
            @if undo_confirmed(&outcome) {
                (crate::views::notice(crate::logic::Tone::Ok, "Line 3's change was undone.", "Restored exactly from its snapshot."))
            } @else {
                (crate::views::notice(crate::logic::Tone::Warn, "The undo was not confirmed.", "The manager did not say the snapshot was restored. Check the machine before you release it."))
            }
            p { "Outcome: " code { (crate::bridges::code_or(Some(&outcome), "not_known")) } }
            p.fine { a href=(back) { "Back" } }
        };
        Ok(done(app, "Undo", "settings", body))
    })())
}

/// The outcome codes of an undo that say the snapshot was restored.
pub(super) fn undo_confirmed(outcome: &str) -> bool {
    matches!(outcome, "undo_restored" | "undone" | "restored" | "exact_undo_restored" | "sample_undone")
}

fn post_repair(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        let (s, b, _) = admin_gate(app, si, form, &["lease_id"], ACTIONS_ANCHOR)?;
        let lease = field(form, "lease_id").filter(|l| crate::bridges::is_action_id(l)).ok_or_else(|| bad(app, ACTIONS_ANCHOR))?;
        let back = lease_back(b, lease);
        si.desk_limits.quarantine.take((app.api.clock)()).map_err(|wait| {
            let mut res = refused(app, DeskRefusal::TooSoon, &back, None);
            res.headers_mut().insert(axum::http::header::RETRY_AFTER, HeaderValue::from(wait));
            res
        })?;
        audit(app, si, s, "admin_quarantine_line3_repair", vec![("lease_id", spud_proto::Value::from(lease))])?;
        b.run_line3_repair(lease, &s.actor).map_err(failed(app, &back))?;
        Ok(see_other(&back, None))
    })())
}

// ------------------------------------------------------------------------- community share

const COMMUNITY_KEYS: [&str; 6] = ["contribution_kind", "owner_ruling", "note", "extra_terms", "format", "expected_sha256"];

/// The extra private terms as typed: split at commas and line breaks, trimmed, at most
/// [`crate::bridges::MAX_COMMUNITY_TERMS`] of at most [`crate::bridges::MAX_COMMUNITY_TERM_CHARS`]
/// characters each. `None` for more, or longer.
fn terms_of(raw: &str) -> Option<Vec<String>> {
    let terms: Vec<String> = raw.split([',', '\n', '\r']).map(str::trim).filter(|t| !t.is_empty()).map(str::to_owned).collect();
    let fine = terms.len() <= crate::bridges::MAX_COMMUNITY_TERMS
        && terms.iter().all(|t| t.chars().count() <= crate::bridges::MAX_COMMUNITY_TERM_CHARS && !t.chars().any(char::is_control));
    fine.then_some(terms)
}

/// A file to keep, served as an attachment and never sniffed.
fn attachment(media_type: &'static str, file_name: &str, body: String) -> Response {
    let Ok(disposition) = HeaderValue::from_str(&format!("attachment; filename=\"{file_name}\"")) else {
        return console_error(ConsoleError::new(503, "export_headers"));
    };
    let mut res = (StatusCode::OK, body).into_response();
    let headers = res.headers_mut();
    headers.insert(axum::http::header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    headers.insert(axum::http::header::CONTENT_DISPOSITION, disposition);
    headers.insert(axum::http::header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(axum::http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// Bounded session-scoped cache of reviewed community-case previews (16 entries, 15 min TTL),
/// with per-(session, request) monotonic generations so an older concurrent preview finishing
/// after a newer re-preview fails or starts can never repopulate the cache (Astra R5 P2).
const MAX_COMMUNITY_PREVIEWS: usize = 16;
const MAX_COMMUNITY_PREVIEW_GENS: usize = 64;
const COMMUNITY_PREVIEW_TTL_SECS: f64 = 900.0;

#[derive(Clone, Debug)]
struct CachedCommunityPreview {
    session_hash: String,
    request: CommunityExportRequest,
    review_sha256: String,
    artifact: CommunityExportArtifact,
    at: f64,
}

#[derive(Clone, Debug, Default)]
pub(super) struct CommunityPreviewCache {
    next_gen: u64,
    generations: std::collections::VecDeque<(String, CommunityExportRequest, u64)>,
    entries: std::collections::VecDeque<CachedCommunityPreview>,
}

fn session_preview_key(s: &SignedIn) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"spudguard.community-preview-session.v1:");
    h.update(s.actor.as_bytes());
    h.update(b":");
    h.update(s.csrf.as_bytes());
    hex::encode(h.finalize())
}

fn begin_community_preview(app: &App, session_hash: &str, request: &CommunityExportRequest, now: f64) -> Option<u64> {
    let mut guard = app.community_previews.lock().ok()?;
    guard.entries.retain(|e| now - e.at <= COMMUNITY_PREVIEW_TTL_SECS && !(e.session_hash == session_hash && &e.request == request));
    guard.next_gen = guard.next_gen.wrapping_add(1).max(1);
    let generation = guard.next_gen;
    guard.generations.retain(|(s, r, _)| !(s == session_hash && r == request));
    while guard.generations.len() >= MAX_COMMUNITY_PREVIEW_GENS {
        guard.generations.pop_front();
    }
    guard.generations.push_back((session_hash.to_owned(), request.clone(), generation));
    Some(generation)
}

fn store_community_preview(app: &App, session_hash: String, request: CommunityExportRequest, generation: u64, review_sha256: String, artifact: CommunityExportArtifact, now: f64) {
    if let Ok(mut guard) = app.community_previews.lock() {
        let is_current = guard.generations.iter().rev().any(|(s, r, g)| s == &session_hash && r == &request && *g == generation);
        if !is_current {
            return;
        }
        guard.entries.retain(|e| now - e.at <= COMMUNITY_PREVIEW_TTL_SECS && !(e.session_hash == session_hash && e.review_sha256 == review_sha256));
        while guard.entries.len() >= MAX_COMMUNITY_PREVIEWS {
            guard.entries.pop_front();
        }
        guard.entries.push_back(CachedCommunityPreview { session_hash, request, review_sha256, artifact, at: now });
    }
}

fn take_cached_community_preview(app: &App, session_hash: &str, request: &CommunityExportRequest, expected_sha: &str, now: f64) -> Option<CommunityExportArtifact> {
    let mut guard = app.community_previews.lock().ok()?;
    guard.entries.retain(|e| now - e.at <= COMMUNITY_PREVIEW_TTL_SECS);
    guard
        .entries
        .iter()
        .rev()
        .find(|e| e.session_hash == session_hash && e.review_sha256 == expected_sha && &e.request == request)
        .map(|e| e.artifact.clone())
}

fn post_community_export(app: &App, form: &[(String, String)], case: &str) -> Response {
    let back = format!("/cases/{case}#community-share");
    settle((|| {
        let s = session(app, form, &COMMUNITY_KEYS)?;
        let bridge = app.views.bridges.case_export.as_ref().filter(|b| b.community_export_enabled()).ok_or_else(|| refused(app, DeskRefusal::NotOffered, &back, None))?;
        let kind = field(form, "contribution_kind").filter(|k| crate::bridges::is_contribution_kind(k)).ok_or_else(|| bad(app, &back))?;
        let ruling = field(form, "owner_ruling").filter(|r| crate::bridges::is_owner_ruling(r)).ok_or_else(|| bad(app, &back))?;
        let format = field(form, "format").unwrap_or("preview");
        if !matches!(format, "preview" | "json" | "markdown") {
            return Err(bad(app, &back));
        }
        // A download names the exact preview it was reviewed from; a preview names none.
        let expected = field(form, "expected_sha256");
        match (format, expected) {
            ("preview", None) => {}
            ("json" | "markdown", Some(e)) if crate::validate::is_sha256_hex(e) => {}
            _ => return Err(bad(app, &back)),
        }
        let note = field(form, "note").map(str::trim).unwrap_or_default();
        if note.chars().count() > crate::bridges::MAX_COMMUNITY_NOTE_CHARS || note.chars().any(|c| c.is_control() && c != '\n') {
            return Err(bad(app, &back));
        }
        let raw_terms = field(form, "extra_terms").unwrap_or_default();
        let terms = terms_of(raw_terms).ok_or_else(|| bad(app, &back))?;
        let request = CommunityExportRequest {
            case_id: case.to_owned(),
            contribution_kind: kind.to_owned(),
            owner_ruling: ruling.to_owned(),
            operator_context: (!note.is_empty()).then(|| note.to_owned()),
            extra_private_terms: terms,
        };
        let now = (app.api.clock)();
        let sess_key = session_preview_key(s);
        let preview_gen = if expected.is_none() {
            begin_community_preview(app, &sess_key, &request, now)
        } else {
            None
        };
        let artifact: CommunityExportArtifact = if let Some(exp) = expected {
            if let Some(cached) = take_cached_community_preview(app, &sess_key, &request, exp, now) {
                cached
            } else {
                bridge.export_community_case(&request).map_err(failed(app, &back))?
            }
        } else {
            bridge.export_community_case(&request).map_err(failed(app, &back))?
        };
        // Fails closed: a bundle in which the console still finds something private is never shown.
        if let Some(code) = crate::bridges::community_artifact_refusal(&artifact) {
            return Err(refused(app, DeskRefusal::Refused(code.to_owned()), &back, None));
        }
        let review_sha = crate::bridges::community_review_sha256(&artifact);
        // The download is the exact bytes that were reviewed, or nothing (Wave 36A, Astra P1 #5).
        if expected.is_some_and(|e| review_sha != e) {
            return Err(refused(app, DeskRefusal::ReviewChanged, &back, None));
        }
        if format == "preview"
            && let Some(generation) = preview_gen
        {
            store_community_preview(app, sess_key, request, generation, review_sha, artifact.clone(), now);
        }
        let short = artifact.bundle_sha256.get(..16).unwrap_or("bundle").to_owned();
        Ok(match format {
            "json" => attachment("application/json", &format!("spudguard-community-case-{short}.json"), artifact.json),
            "markdown" => attachment("text/markdown; charset=utf-8", &format!("spudguard-community-case-{short}.md"), artifact.markdown),
            _ => {
                let asked = q::CommunityAsked { kind: kind.to_owned(), ruling: ruling.to_owned(), note: note.to_owned(), terms: raw_terms.to_owned() };
                let desk = desk_of(app, now);
                let body = maud::html! {
                    (q::community_card(desk, case, Some((&asked, &artifact))))
                    p.fine { a href={ "/cases/" (case) } { "Back to the case" } }
                };
                done(app, q::COMMUNITY_HEADING, "needs-you", body)
            }
        })
    })())
}

// ------------------------------------------------------------------- community batch (38B)

const COMMUNITY_BATCH_KEYS: [&str; 5] = ["limit", "filter", "extra_terms", "format", "expected_sha256"];

/// Bounded session-scoped cache of reviewed batch previews: at most [`MAX_BATCH_PREVIEWS`]
/// batches (one a session), each for [`BATCH_PREVIEW_TTL_SECS`], with per-(session, request)
/// monotonic generations as the single-case cache has (Wave 37F), so an older concurrent preview
/// that finishes after a newer re-preview failed or started never repopulates it. A batch is
/// built with a fresh random salt; its download is only ever the exact bytes that were reviewed.
const MAX_BATCH_PREVIEWS: usize = 4;
const MAX_BATCH_PREVIEW_GENS: usize = 16;
const BATCH_PREVIEW_TTL_SECS: f64 = 900.0;

#[derive(Clone, Debug)]
struct CachedBatchPreview {
    session_hash: String,
    request: CommunityBatchExportRequest,
    review_sha256: String,
    artifact: Arc<CommunityBatchExportArtifact>,
    at: f64,
}

#[derive(Clone, Debug, Default)]
pub(super) struct CommunityBatchPreviewCache {
    next_gen: u64,
    generations: std::collections::VecDeque<(String, CommunityBatchExportRequest, u64)>,
    entries: std::collections::VecDeque<CachedBatchPreview>,
}

/// Allocate the next monotonic preview generation and register its status job atomically
/// (lock order strictly `community_batch_previews` -> `builds.jobs`, never reversed), so an
/// older concurrent preview can never register after a newer one and remove the newer status job
/// (Astra R11 P2).
fn begin_batch_preview_and_job(
    app: &App,
    session_hash: &str,
    request: &CommunityBatchExportRequest,
    asked: &q::CommunityBatchAsked,
    token: &str,
    now: f64,
) -> Option<u64> {
    let mut guard = app.community_batch_previews.lock().ok()?;
    // A new preview of a session replaces what it reviewed before: one batch a session.
    guard.entries.retain(|e| now - e.at <= BATCH_PREVIEW_TTL_SECS && e.session_hash != session_hash);
    guard.next_gen = guard.next_gen.wrapping_add(1).max(1);
    let generation = guard.next_gen;
    guard.generations.retain(|(s, r, _)| !(s == session_hash && r == request));
    while guard.generations.len() >= MAX_BATCH_PREVIEW_GENS {
        guard.generations.pop_front();
    }
    guard.generations.push_back((session_hash.to_owned(), request.clone(), generation));
    record_job(
        &app.community_batch_builds,
        BatchJob {
            token: token.to_owned(),
            session_hash: session_hash.to_owned(),
            generation,
            request: request.clone(),
            asked: asked.clone(),
            at: now,
            state: BatchJobState::Running,
        },
        now,
    );
    Some(generation)
}

fn store_batch_preview(previews: &std::sync::Mutex<CommunityBatchPreviewCache>, session_hash: String, request: CommunityBatchExportRequest, generation: u64, review_sha256: String, artifact: Arc<CommunityBatchExportArtifact>, now: f64) {
    if let Ok(mut guard) = previews.lock() {
        let is_current = guard.generations.iter().rev().any(|(s, r, g)| s == &session_hash && r == &request && *g == generation);
        if !is_current {
            return;
        }
        guard.entries.retain(|e| now - e.at <= BATCH_PREVIEW_TTL_SECS && e.session_hash != session_hash);
        while guard.entries.len() >= MAX_BATCH_PREVIEWS {
            guard.entries.pop_front();
        }
        guard.entries.push_back(CachedBatchPreview { session_hash, request, review_sha256, artifact, at: now });
    }
}

/// Whether a preview of this session and request is still being built: the generation it was
/// given is still the newest. A preview whose build failed gives its generation up.
fn end_batch_preview(previews: &std::sync::Mutex<CommunityBatchPreviewCache>, session_hash: &str, request: &CommunityBatchExportRequest, generation: u64) {
    if let Ok(mut guard) = previews.lock() {
        guard.generations.retain(|(s, r, g)| !(s == session_hash && r == request && *g == generation));
    }
}

fn take_cached_batch_preview(app: &App, session_hash: &str, request: &CommunityBatchExportRequest, expected_sha: &str, now: f64) -> Option<Arc<CommunityBatchExportArtifact>> {
    let mut guard = app.community_batch_previews.lock().ok()?;
    guard.entries.retain(|e| now - e.at <= BATCH_PREVIEW_TTL_SECS);
    guard
        .entries
        .iter()
        .rev()
        .find(|e| e.session_hash == session_hash && e.review_sha256 == expected_sha && &e.request == request)
        .map(|e| Arc::clone(&e.artifact))
}

/// How many cases the form asked for: [`crate::bridges::DEFAULT_COMMUNITY_BATCH_CASES`] when it
/// names none, `None` for anything that is not a whole number from 1 to 5,000.
fn batch_limit(raw: Option<&str>) -> Option<u32> {
    let Some(raw) = raw.map(str::trim) else { return Some(crate::bridges::DEFAULT_COMMUNITY_BATCH_CASES) };
    let digits = raw.replace(',', "");
    if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok().filter(|n| (1..=crate::bridges::MAX_COMMUNITY_BATCH_CASES).contains(n))
}

// ------------------------------------------------- a batch built apart from its form (39N)

/// How long the preview form waits for its batch before it answers with a page that follows the
/// build instead (Wave 39N): a batch of 5,000 cases on a slow machine takes longer than a request
/// may ([`REQUEST_SECONDS`], which stays as it is).
pub(super) const BATCH_SYNC_WAIT_SECONDS: u64 = 8;
const _: () = assert!(BATCH_SYNC_WAIT_SECONDS < REQUEST_SECONDS);
/// Batch builds running at once, also after their forms were answered: as many as the form's own
/// places ([`MAX_COMMUNITY_BATCH_JOBS`]), so answering early never lets more run than before. Two,
/// not one: a re-preview of the same batch may start while an older one runs, and the newer one's
/// generation then keeps the older one out of the cache (Wave 37F, the 38B concurrency test).
const MAX_BATCH_BUILDS: usize = MAX_COMMUNITY_BATCH_JOBS;
/// Batch builds followed at once, each for this long after it started or finished.
const MAX_BATCH_JOBS: usize = 16;
const BATCH_JOB_TTL_SECS: f64 = 900.0;
/// How often the page that follows a build looks again by itself.
const BATCH_STATUS_REFRESH_SECONDS: u32 = 2;

#[cfg(test)]
thread_local! {
    /// What [`BatchBuilds::new`] takes instead of [`BATCH_SYNC_WAIT_SECONDS`] on this thread, so a
    /// test can reach the page that follows a build in milliseconds.
    pub(super) static TEST_BATCH_SYNC_WAIT: std::cell::Cell<Option<std::time::Duration>> = const { std::cell::Cell::new(None) };
}

fn batch_sync_wait() -> std::time::Duration {
    let wait = std::time::Duration::from_secs(BATCH_SYNC_WAIT_SECONDS);
    #[cfg(test)]
    let wait = TEST_BATCH_SYNC_WAIT.with(std::cell::Cell::get).unwrap_or(wait);
    wait
}

/// The batch builds of a console: their places, the builds a session follows, and how long the
/// preview form waits for one.
pub(super) struct BatchBuilds {
    places: Arc<Semaphore>,
    jobs: std::sync::Mutex<std::collections::VecDeque<BatchJob>>,
    sync_wait: std::time::Duration,
}

impl BatchBuilds {
    pub(super) fn new() -> Self {
        Self { places: Arc::new(Semaphore::new(MAX_BATCH_BUILDS)), jobs: std::sync::Mutex::new(std::collections::VecDeque::new()), sync_wait: batch_sync_wait() }
    }
}

/// One batch being built, or built, for one session: what was asked, and how it went.
struct BatchJob {
    /// 32 lowercase hex characters from the system's random source.
    token: String,
    session_hash: String,
    /// The monotonic preview generation allocated when this job started (Astra R11 P2).
    generation: u64,
    request: CommunityBatchExportRequest,
    asked: q::CommunityBatchAsked,
    /// When it started, then when it finished.
    at: f64,
    state: BatchJobState,
}

#[derive(Clone)]
enum BatchJobState {
    Running,
    /// Its preview is in the cache under this review digest (unless a newer preview replaced it).
    Ready { review_sha256: String },
    Failed(DeskRefusal),
}

/// What a batch's build ended with: the checked batch and its review digest, or why not.
type BatchOutcome = std::result::Result<(Arc<CommunityBatchExportArtifact>, String), DeskRefusal>;

/// What the preview form answers with.
enum BatchPreview {
    /// Built within [`BATCH_SYNC_WAIT_SECONDS`]: its page now.
    Built(Arc<CommunityBatchExportArtifact>),
    /// Still being built: the token of the page that follows it.
    Following(String),
}

/// A build's own end, kept by its thread: whatever happens to the thread (a refusal, an error, a
/// panic inside the bridge), dropping this gives the build's place back, and a build that did not
/// finish gives up its preview generation and is marked failed.
struct BuildEnd {
    place: Option<tokio::sync::OwnedSemaphorePermit>,
    previews: Arc<std::sync::Mutex<CommunityBatchPreviewCache>>,
    builds: Arc<BatchBuilds>,
    clock: crate::api::Clock,
    session_hash: String,
    request: CommunityBatchExportRequest,
    generation: u64,
    token: String,
    finished: bool,
}

impl BuildEnd {
    /// The build is done: its preview stored (only if its generation is still the newest), or its
    /// generation given up; its place given back; and what the page that follows it will show.
    fn finish(&mut self, outcome: &BatchOutcome) {
        let now = (self.clock)();
        let state = match outcome {
            Ok((artifact, review)) => {
                store_batch_preview(&self.previews, self.session_hash.clone(), self.request.clone(), self.generation, review.clone(), Arc::clone(artifact), now);
                BatchJobState::Ready { review_sha256: review.clone() }
            }
            Err(refusal) => {
                end_batch_preview(&self.previews, &self.session_hash, &self.request, self.generation);
                BatchJobState::Failed(refusal.clone())
            }
        };
        drop(self.place.take());
        settle_job(&self.builds, &self.token, state, now);
        self.finished = true;
    }
}

impl Drop for BuildEnd {
    fn drop(&mut self) {
        if !self.finished {
            end_batch_preview(&self.previews, &self.session_hash, &self.request, self.generation);
            drop(self.place.take());
            settle_job(&self.builds, &self.token, BatchJobState::Failed(DeskRefusal::Refused("community_batch_failed".into())), (self.clock)());
        }
    }
}

/// Build a batch and check it, once: bounded, of its shape, its digest true, its preview the start
/// of its file, and nothing private in any line ([`crate::bridges::community_batch_artifact_refusal`]).
fn build_batch(bridge: &dyn crate::bridges::CaseExportUiBridge, request: &CommunityBatchExportRequest) -> BatchOutcome {
    let built = bridge.export_community_batch(request).map_err(|e| DeskRefusal::Refused(crate::bridges::code_or(Some(e.code()), "not_known")))?;
    if let Some(code) = crate::bridges::community_batch_artifact_refusal(&built) {
        return Err(DeskRefusal::Refused(code.to_owned()));
    }
    let review = crate::bridges::community_batch_review_sha256(&built);
    Ok((Arc::new(built), review))
}

/// A fresh job token: 16 bytes from the system's random source, as 32 lowercase hex characters.
fn batch_job_token() -> Option<String> {
    let mut raw = [0u8; 16];
    getrandom::getrandom(&mut raw).ok()?;
    Some(hex::encode(raw))
}

/// Whether `token` is a job token's shape: 32 lowercase hex characters.
fn is_batch_job_token(token: &str) -> bool {
    token.len() == 32 && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The query of the page that follows a build: exactly `job=` and a job token, else `None`.
pub(super) fn batch_status_query(query: &str) -> Option<String> {
    query.strip_prefix("job=").filter(|t| is_batch_job_token(t)).map(str::to_owned)
}

/// The address of the page that follows the build of `token`.
fn batch_status_href(token: &str) -> String {
    format!("{}?job={token}", crate::phone::COMMUNITY_BATCH_STATUS_PATH)
}

/// Follow a build: the session's earlier jobs and those past their time go, and the oldest go
/// while there are [`MAX_BATCH_JOBS`] (finished ones first).
fn record_job(builds: &BatchBuilds, job: BatchJob, now: f64) {
    if let Ok(mut jobs) = builds.jobs.lock() {
        jobs.retain(|j| now - j.at <= BATCH_JOB_TTL_SECS);
        // Never let a superseded older preview evict or replace a newer job for the same session
        // (Astra R11 P2).
        if jobs.iter().any(|j| j.session_hash == job.session_hash && j.generation > job.generation) {
            return;
        }
        jobs.retain(|j| j.session_hash != job.session_hash);
        while jobs.len() >= MAX_BATCH_JOBS {
            match jobs.iter().position(|j| !matches!(j.state, BatchJobState::Running)) {
                Some(done) => drop(jobs.remove(done)),
                None => drop(jobs.pop_front()),
            }
        }
        jobs.push_back(job);
    }
}

/// How a build went, when it is still followed.
fn settle_job(builds: &BatchBuilds, token: &str, state: BatchJobState, now: f64) {
    if let Ok(mut jobs) = builds.jobs.lock()
        && let Some(job) = jobs.iter_mut().find(|j| j.token == token)
    {
        job.state = state;
        job.at = now;
    }
}

/// Stop following a build whose form was answered with its outcome.
fn forget_job(builds: &BatchBuilds, token: &str) {
    if let Ok(mut jobs) = builds.jobs.lock() {
        jobs.retain(|j| j.token != token);
    }
}

/// The job of `token` when this session follows it and it is not past its time: what was asked,
/// and how it is going. `None` for any other: unknown, expired, or another session's.
fn session_job(builds: &BatchBuilds, token: &str, session_hash: &str, now: f64) -> Option<(CommunityBatchExportRequest, q::CommunityBatchAsked, BatchJobState)> {
    let mut jobs = builds.jobs.lock().ok()?;
    jobs.retain(|j| now - j.at <= BATCH_JOB_TTL_SECS);
    jobs.iter()
        .find(|j| bool::from(j.token.as_bytes().ct_eq(token.as_bytes())) && j.session_hash == session_hash)
        .map(|j| (j.request.clone(), j.asked.clone(), j.state.clone()))
}

/// Build a batch's preview on a thread of its own and wait up to the form's wait for it. Refused
/// at once, with nothing started, when every build place is taken. The build itself is exactly
/// as before: its preview generation is taken first (Wave 37F), the batch is checked once, and
/// stored only if that generation is still the newest.
fn preview_batch(app: &App, bridge: &Arc<dyn crate::bridges::CaseExportUiBridge>, session_hash: &str, request: &CommunityBatchExportRequest, asked: &q::CommunityBatchAsked, now: f64) -> std::result::Result<BatchPreview, DeskRefusal> {
    let builds = &app.community_batch_builds;
    let place = builds.places.clone().try_acquire_owned().map_err(|_| DeskRefusal::Busy)?;
    let token = batch_job_token().ok_or_else(|| DeskRefusal::Refused("community_batch_unavailable".into()))?;
    let generation = begin_batch_preview_and_job(app, session_hash, request, asked, &token, now).ok_or(DeskRefusal::Busy)?;
    let mut end = BuildEnd {
        place: Some(place),
        previews: Arc::clone(&app.community_batch_previews),
        builds: Arc::clone(builds),
        clock: app.api.clock.clone(),
        session_hash: session_hash.to_owned(),
        request: request.clone(),
        generation,
        token: token.clone(),
        finished: false,
    };
    let (tx, rx) = std::sync::mpsc::sync_channel::<BatchOutcome>(1);
    let bridge = Arc::clone(bridge);
    let started = std::thread::Builder::new().name("spud-batch-export".into()).spawn(move || {
        let outcome = build_batch(bridge.as_ref(), &end.request);
        end.finish(&outcome);
        drop(end);
        let _ = tx.send(outcome);
    });
    if started.is_err() {
        // The thread never ran: its end was dropped with it, and gave everything back.
        forget_job(builds, &token);
        return Err(DeskRefusal::Refused("community_batch_unavailable".into()));
    }
    match rx.recv_timeout(builds.sync_wait) {
        Ok(outcome) => {
            forget_job(builds, &token);
            outcome.map(|(artifact, _)| BatchPreview::Built(artifact))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(BatchPreview::Following(token)),
        // The build's thread ended without an outcome (a panic): its end marked it failed.
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            forget_job(builds, &token);
            Err(DeskRefusal::Refused("community_batch_failed".into()))
        }
    }
}

/// The batch preview, as the form and the page that follows a build show it.
fn batch_preview_page(app: &App, asked: &q::CommunityBatchAsked, artifact: &CommunityBatchExportArtifact, now: f64) -> Response {
    let desk = desk_of(app, now);
    let body = maud::html! {
        (q::community_batch_card(desk, Some((asked, artifact))))
        p.fine { a href="/case-list" { "Back to the cases" } }
    };
    done(app, q::COMMUNITY_BATCH_HEADING, "cases", body)
}

/// `GET /cases/community-batch-export/status?job=<token>` (Wave 39N): the page that follows a
/// batch being built, for the session that asked for it only. While it runs, a page with no form
/// and no script that looks again by itself; once built, the same preview the form shows, from
/// the reviewed cache; when refused, the same refusal. Any job that is not this session's, or no
/// longer followed, is the same 404, which says nothing of whether it exists.
pub(super) fn batch_status(app: &App, token: &str) -> Response {
    let back = q::COMMUNITY_BATCH_ANCHOR;
    let now = (app.api.clock)();
    let job = match &app.access {
        Access::Session(s) => session_job(&app.community_batch_builds, token, &session_preview_key(s), now).map(|job| (session_preview_key(s), job)),
        _ => None,
    };
    let Some((session_hash, (request, asked, state))) = job else {
        return html_status(404, phone_shell(app, "Not found", None, "cases", true, q::community_batch_job_gone()));
    };
    match state {
        BatchJobState::Running => {
            let href = batch_status_href(token);
            Html(phone_shell_refreshing(app, q::COMMUNITY_BATCH_HEADING, "cases", BATCH_STATUS_REFRESH_SECONDS, q::community_batch_building(request.limit, &href))).into_response()
        }
        BatchJobState::Ready { review_sha256 } => match take_cached_batch_preview(app, &session_hash, &request, &review_sha256, now) {
            Some(artifact) => batch_preview_page(app, &asked, &artifact, now),
            None => *refused(app, DeskRefusal::ReviewChanged, back, None),
        },
        BatchJobState::Failed(refusal) => *refused(app, refusal, back, None),
    }
}

fn post_community_batch(app: &App, form: &[(String, String)]) -> Response {
    let back = q::COMMUNITY_BATCH_ANCHOR;
    settle((|| {
        let s = session(app, form, &COMMUNITY_BATCH_KEYS)?;
        let bridge = app.views.bridges.case_export.as_ref().filter(|b| b.community_export_enabled()).ok_or_else(|| refused(app, DeskRefusal::NotOffered, back, None))?;
        let raw_limit = field(form, "limit");
        let limit = batch_limit(raw_limit).ok_or_else(|| bad(app, back))?;
        let filter = field(form, "filter").unwrap_or("all");
        if !crate::bridges::is_batch_filter(filter) {
            return Err(bad(app, back));
        }
        let format = field(form, "format").unwrap_or("preview");
        // A download names the exact preview it was reviewed from; a preview names none.
        let expected = field(form, "expected_sha256");
        match (format, expected) {
            ("preview", None) => {}
            ("jsonl", Some(e)) if crate::validate::is_sha256_hex(e) => {}
            _ => return Err(bad(app, back)),
        }
        let raw_terms = field(form, "extra_terms").unwrap_or_default();
        let terms = terms_of(raw_terms).ok_or_else(|| bad(app, back))?;
        let request = CommunityBatchExportRequest { limit, filter: filter.to_owned(), extra_private_terms: terms };
        let now = (app.api.clock)();
        let sess_key = session_preview_key(s);
        let asked = q::CommunityBatchAsked { limit: raw_limit.map_or_else(|| limit.to_string(), |l| l.trim().to_owned()), filter: filter.to_owned(), terms: raw_terms.to_owned() };
        let Some(exp) = expected else {
            // A preview: built and checked once, on a thread of its own (Wave 39N). Built in time,
            // its page now; still building, the page that follows it.
            return match preview_batch(app, bridge, &sess_key, &request, &asked, now) {
                Ok(BatchPreview::Built(artifact)) => Ok(batch_preview_page(app, &asked, &artifact, now)),
                Ok(BatchPreview::Following(token)) => Ok(see_other(&batch_status_href(&token), None)),
                Err(refusal) => Err(refused(app, refusal, back, None)),
            };
        };
        // A download is served from the reviewed preview only: a batch is salted afresh every
        // time it is built, so building it again could never give the reviewed bytes.
        let artifact = take_cached_batch_preview(app, &sess_key, &request, exp, now).ok_or_else(|| refused(app, DeskRefusal::ReviewChanged, back, None))?;
        // Fails closed, on the download too, checked again apart from the preview: a batch in
        // which the console finds something private is never served, and a download is the exact
        // bytes that were reviewed.
        if let Some(code) = crate::bridges::community_batch_artifact_refusal(&artifact) {
            return Err(refused(app, DeskRefusal::Refused(code.to_owned()), back, None));
        }
        if crate::bridges::community_batch_review_sha256(&artifact) != exp {
            return Err(refused(app, DeskRefusal::ReviewChanged, back, None));
        }
        let short = artifact.batch_sha256.get(..16).unwrap_or("batch");
        let name = format!("spudguard-community-batch-{}-{short}.jsonl", artifact.case_count);
        Ok(attachment("application/x-ndjson; charset=utf-8", &name, artifact.jsonl.clone()))
    })())
}

// ---------------------------------------------------------------------------------- the door

/// One of this module's forms. `None` for a path that is none of them.
pub(super) fn post(app: &App, si: &SignInApp, path: &str, form: &[(String, String)]) -> Option<Response> {
    Some(match path {
        "/actions/mode" => post_mode(app, si, form),
        "/actions/emergency-stop" => post_emergency_stop(app, si, form),
        "/actions/network-host/save" => post_network_host_save(app, si, form),
        "/actions/network-host/toggle" => post_network_host_toggle(app, si, form),
        "/actions/network-host/test" => post_network_host_test(app, si, form),
        "/actions/allowlist/save" => post_allowlist_save(app, si, form),
        "/actions/allowlist/toggle" => post_allowlist_toggle(app, si, form),
        "/actions/playbook/toggle" => post_playbook_toggle(app, si, form),
        "/actions/quarantine/release" => post_release(app, si, form),
        "/actions/quarantine/undo" => post_undo(app, si, form),
        REPAIR_PATH => post_repair(app, si, form),
        crate::phone::COMMUNITY_BATCH_PATH => post_community_batch(app, form),
        path => post_community_export(app, form, crate::phone::community_export_case(path)?),
    })
}

#[cfg(test)]
mod batch_job_order_tests {
    use super::*;

    #[test]
    fn older_generation_never_evicts_newer_status_job_for_same_session() {
        let builds = BatchBuilds::new();
        let req = CommunityBatchExportRequest { limit: 10, filter: "all".into(), extra_private_terms: Vec::new() };
        let asked = q::CommunityBatchAsked { limit: "10".into(), filter: "all".into(), terms: String::new() };
        let newer = BatchJob {
            token: "b".repeat(32),
            session_hash: "sess-a".into(),
            generation: 2,
            request: req.clone(),
            asked: asked.clone(),
            at: 100.0,
            state: BatchJobState::Running,
        };
        let older = BatchJob {
            token: "a".repeat(32),
            session_hash: "sess-a".into(),
            generation: 1,
            request: req,
            asked,
            at: 100.0,
            state: BatchJobState::Running,
        };
        record_job(&builds, newer, 100.0);
        // Simulate an older concurrent request attempting to register after the newer one.
        record_job(&builds, older, 100.0);
        assert!(session_job(&builds, &"b".repeat(32), "sess-a", 101.0).is_some(), "newer job must remain reachable");
        assert!(session_job(&builds, &"a".repeat(32), "sess-a", 101.0).is_none(), "superseded older job must not displace newer");
    }
}

#[cfg(test)]
#[path = "../quarantine_server_tests.rs"]
mod tests;
