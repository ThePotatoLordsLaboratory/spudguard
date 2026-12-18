//! The admin forms of the Settings page ([`crate::admin`]): unlock, lock, try a model, choose
//! one, and the switches. Each needs a signed-in session of the last 14 days and its CSRF token
//! (the guard has checked `Host` and `Origin` already), and all but unlock and lock a live
//! unlock. What they ask goes to the manager through the change inbox; nothing here changes the
//! manager's files, and no key is written anywhere but its own file. A key file that nothing
//! names any more is removed on the way ([`sweep_keys`]).

use super::*;
use crate::admin::{self, AdminAuth, AdminDesk, AdminState, Attempt, ModelTest, Receipt};
use crate::changes::{ChangeInbox, NewChange};
use crate::model_control::{CustomModel, ModelControl, OAuthModel, Selection, Slot, SlotNow};
use crate::phone::{SignedIn, field};
use crate::views::admin::{AdminPage, AdminRefusal, Home, Who};
use crate::views::phone::Refusal;

pub(super) type Outcome<T> = std::result::Result<T, Box<Response>>;

pub(super) fn refuse(app: &App, r: AdminRefusal) -> Box<Response> {
    let wait = (r == AdminRefusal::LockedOut).then_some(admin::LOCKOUT_SECONDS.unsigned_abs());
    refuse_for(app, r, wait)
}

/// [`refuse`], to be tried again after `wait` seconds.
fn refuse_for(app: &App, r: AdminRefusal, wait: Option<u64>) -> Box<Response> {
    let page = phone_shell(app, "Not done", None, "settings", true, crate::views::admin::refusal(r));
    let mut res = html_status(r.status(), page);
    if let Some(seconds) = wait {
        res.headers_mut().insert(axum::http::header::RETRY_AFTER, HeaderValue::from(seconds));
    }
    Box::new(res)
}

pub(super) fn not_asked(app: &App, r: Refusal) -> Box<Response> {
    Box::new(change_refusal(app, r))
}

/// The refusal of an error of [`crate::admin`].
pub(super) fn refuse_error(app: &App, e: ConsoleError) -> Box<Response> {
    match e.code() {
        "admin_locked_out" => refuse(app, AdminRefusal::LockedOut),
        "admin_unlock_refused" => refuse(app, AdminRefusal::Wrong),
        "admin_unlock_required" => refuse(app, AdminRefusal::Locked),
        "admin_hardware_key_required" => refuse(app, AdminRefusal::HardwareKeyRequired),
        "admin_file_unreadable" | "admin_file_invalid" => refuse(app, AdminRefusal::Files),
        "model_key_not_saved" | "model_key_unreadable" | "model_key_mismatch" => refuse(app, AdminRefusal::Key),
        "invalid_model_key" => refuse(app, AdminRefusal::BadModel),
        "csrf_required" => not_asked(app, Refusal::Csrf),
        "recent_sign_in_required" => not_asked(app, Refusal::Stale),
        "authentication_required" => not_asked(app, Refusal::SignedOut),
        _ => not_asked(app, Refusal::Unavailable),
    }
}

pub(super) fn settle(done: Outcome<Response>) -> Response {
    done.unwrap_or_else(|refused| *refused)
}

/// The session behind a form: its token right, its sign-in recent, its fields no others.
pub(super) fn session<'a>(app: &'a App, form: &[(String, String)], keys: &[&str]) -> Outcome<&'a SignedIn> {
    let Access::Session(s) = &app.access else { return Err(not_asked(app, Refusal::SignedOut)) };
    if !field(form, "csrf").is_some_and(|c| s.csrf_matches(c)) {
        return Err(not_asked(app, Refusal::Csrf));
    }
    if !s.may_answer((app.api.clock)()) {
        return Err(not_asked(app, Refusal::Stale));
    }
    if form.iter().any(|(k, _)| k != "csrf" && !keys.contains(&k.as_str())) {
        return Err(not_asked(app, Refusal::BadForm));
    }
    Ok(s)
}

pub(super) fn store(app: &App, si: &SignInApp) -> Outcome<crate::operator::OperatorStore> {
    operator_store(app, si).map_err(|_| not_asked(app, Refusal::Unavailable))
}

pub(super) fn desk<'a>(app: &App, si: &'a SignInApp) -> Outcome<&'a AdminDesk> {
    si.admin.as_ref().ok_or_else(|| not_asked(app, Refusal::NotSetUp))
}

/// The session's unlock now, read only.
pub(super) fn unlocked(app: &App, si: &SignInApp, s: &SignedIn) -> Outcome<AdminAuth> {
    admin::state(&si.settings.operator_store, &s.token, (app.api.clock)())
        .map_err(|e| refuse_error(app, e))?
        .unlocked
        .ok_or_else(|| refuse(app, AdminRefusal::Locked))
}

fn control(app: &App) -> Outcome<ModelControl> {
    match app.views.live.as_ref().map(|l| l.model_control()) {
        Some(crate::live::LiveReading::Available(c)) => Ok(c),
        _ => Err(not_asked(app, Refusal::Unavailable)),
    }
}

/// The page a form came from ([`Home::from_form`]): the only thing its `back` field can say.
fn home_of(app: &App, form: &[(String, String)]) -> Outcome<Home> {
    Home::from_form(field(form, "back")).ok_or_else(|| not_asked(app, Refusal::BadForm))
}

pub(super) fn post_unlock(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        let s = session(
            app,
            form,
            &["method", "key", "code", "signature", "credential_id", "authenticator_data", "client_data_json", "back"],
        )?;
        let home = home_of(app, form)?;
        let desk = desk(app, si)?;
        let given = |k: &str| field(form, k).unwrap_or("");
        let method = given("method");
        let mut store = store(app, si)?;
        // Anything still queued for the manager goes first, if its inbox takes it now.
        relay(si, &mut store);
        let attempt = match method {
            "challenge" => {
                admin::new_challenge(&mut store, &desk.settings, s).map_err(|e| refuse_error(app, e))?;
                return Ok(see_other(home.admin_anchor(), None));
            }
            "admin_key" => Attempt::Key(given("key")),
            "totp" => Attempt::Code(given("code")),
            "ssh" => Attempt::Signature(given("signature")),
            "webauthn" => Attempt::WebAuthn {
                credential_id: given("credential_id"),
                authenticator_data: given("authenticator_data"),
                client_data_json: given("client_data_json"),
                signature: given("signature"),
            },
            _ => return Err(not_asked(app, Refusal::BadForm)),
        };
        admin::unlock(&mut store, &desk.settings, s, &attempt).map_err(|e| refuse_error_at(app, e, home))?;
        sweep_keys(app, si, desk);
        Ok(see_other(home.admin_anchor(), None))
    })())
}

/// Refusal variant preserving the page (`settings` vs `models`) that initiated the unlock attempt.
fn refuse_error_at(app: &App, e: ConsoleError, home: Home) -> Box<Response> {
    if home == Home::Models && matches!(e.code(), "admin_locked_out" | "admin_unlock_refused" | "admin_unlock_required")
    {
        let refusal = match e.code() {
            "admin_locked_out" => AdminRefusal::LockedOut,
            "admin_unlock_refused" => AdminRefusal::Wrong,
            _ => AdminRefusal::Locked,
        };
        let body = maud::html! {
            (crate::views::admin::refusal(refusal))
            p.fine { a href=(home.admin_anchor()) { "Return to AI & Models admin access" } }
        };
        let html = phone_shell(app, "Not done", None, "models", true, body);
        let mut res = html_status(refusal.status(), html);
        if refusal == AdminRefusal::LockedOut {
            res.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, HeaderValue::from(admin::LOCKOUT_SECONDS.unsigned_abs()));
        }
        return Box::new(res);
    }
    refuse_error(app, e)
}

/// Extract the bare hostname/IP (without scheme, path, or `:port`) for WebAuthn RP ID.
fn strip_host_port(raw: &str) -> String {
    let trimmed =
        raw.trim().trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or("");
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        trimmed.split(':').next().unwrap_or("")
    };
    host.to_ascii_lowercase()
}

/// Derive the WebAuthn RP ID from `public_host` (stripping optional `:port`) or fallback to the
/// console's bound host when `admin_passkeys_file` does not exist yet (first-time enrollment).
fn bootstrap_rp_id(app: &App, si: &SignInApp) -> String {
    if let Some(pub_host) = si.settings.public_host.as_deref() {
        let host = strip_host_port(pub_host);
        if !host.is_empty() {
            return host;
        }
    }
    strip_host_port(app.host.as_str())
}

/// Render the isolated `/settings/passkey` WebAuthn ceremony page with a fresh single-use challenge
/// and dedicated `PASSKEY_CSP` + `PASSKEY_PERMISSIONS_POLICY` headers.
/// When `admin_passkeys_file` is configured and genuinely absent (`NotFound`), renders in
/// registration-only mode so the operator can enroll their very first key without a 503 deadlock.
/// Existing files that are malformed, unreadable, or unsafe still fail closed with 503.
pub(super) fn passkey_ceremony_response(app: &App, back: Option<&str>) -> Response {
    settle((|| {
        let Access::Session(s) = &app.access else { return Err(not_asked(app, Refusal::SignedOut)) };
        if !s.may_answer((app.api.clock)()) {
            return Err(not_asked(app, Refusal::Stale));
        }
        let Some(si) = app.sign_in.as_ref() else { return Err(not_asked(app, Refusal::NotSetUp)) };
        let desk = desk(app, si)?;
        let Some(passkeys_path) = desk.settings.passkeys_file.as_deref() else {
            return Err(not_asked(app, Refusal::NotSetUp));
        };
        let (rp_id, challenge, cred_csv, labels_owned) = match std::fs::symlink_metadata(passkeys_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // First-time registration mode: no key pinned yet, no unlock challenge minted.
                (bootstrap_rp_id(app, si), String::new(), String::new(), Vec::new())
            }
            _ => {
                let cfg = crate::webauthn::PasskeyConfig::load(passkeys_path)
                    .map_err(|code| refuse_error(app, ConsoleError::new(503, code)))?;
                let mut store = store(app, si)?;
                let challenge =
                    admin::new_webauthn_challenge(&mut store, &desk.settings, s).map_err(|e| refuse_error(app, e))?;
                let labels: Vec<(String, String)> =
                    cfg.credentials.iter().map(|c| (c.label.clone(), c.kind.as_str().to_owned())).collect();
                let cred_csv = cfg.credential_ids_csv();
                (cfg.rp_id, challenge, cred_csv, labels)
            }
        };
        let labels: Vec<(&str, &str)> = labels_owned.iter().map(|(l, k)| (l.as_str(), k.as_str())).collect();
        let body =
            crate::views::admin::passkey_ceremony_page(s.csrf.as_str(), &rp_id, &challenge, &cred_csv, back, &labels);
        let html = phone_shell(app, "Passkey unlock", None, "settings", true, body);
        let mut res = Html(html).into_response();
        res.extensions_mut().insert(ExportHeaders(vec![
            ("content-security-policy", crate::webauthn::PASSKEY_CSP.to_owned()),
            ("permissions-policy", crate::webauthn::PASSKEY_PERMISSIONS_POLICY.to_owned()),
        ]));
        Ok(res)
    })())
}

pub(super) fn post_lock(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        // Locking never waits on a recent sign-in.
        let Access::Session(s) = &app.access else { return Err(not_asked(app, Refusal::SignedOut)) };
        if !field(form, "csrf").is_some_and(|c| s.csrf_matches(c)) {
            return Err(not_asked(app, Refusal::Csrf));
        }
        let home = home_of(app, form)?;
        let mut store = store(app, si)?;
        // Locked here first, whatever the manager's inbox does: the unlock's id is queued
        // ([`admin::lock`]) and handed over now if the inbox takes it, else later.
        admin::lock(&mut store, s).map_err(|e| refuse_error(app, e))?;
        let delivered = relay(si, &mut store);
        if let Some(desk) = &si.admin {
            sweep_keys(app, si, desk);
        }
        let back = if delivered { home.admin_anchor() } else { crate::views::admin::ADMIN_LOCK_QUEUED_ANCHOR };
        Ok(see_other(back, None))
    })())
}

const MODEL_KEYS: [&str; 12] = [
    "request_id",
    "slot",
    "kind",
    "old",
    "profile",
    "endpoint",
    "model",
    "api_key",
    "plain_http",
    "allow_external",
    "back",
    "oauth_provider",
];

/// A custom model as a form gave it.
struct Given<'a> {
    endpoint: &'a str,
    model: &'a str,
    key: Option<&'a str>,
    plain_http: bool,
    allow_external: bool,
}

/// Whether a key may go to `endpoint`: over HTTPS, or to this machine itself, by an address that
/// is one from its first character to its last.
fn may_carry_key(endpoint: &str) -> bool {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    if endpoint.starts_with("https://") {
        return true;
    }
    let Some(host) = endpoint.strip_prefix("http://").and_then(|rest| rest.split('/').next()) else { return false };
    let bracketed = || host.strip_prefix('[')?.strip_suffix(']')?.parse::<Ipv6Addr>().ok();
    let ip = host
        .parse::<SocketAddr>()
        .map(|a| a.ip())
        .ok()
        .or_else(|| host.parse::<Ipv4Addr>().ok().map(IpAddr::V4))
        .or_else(|| bracketed().map(IpAddr::V6));
    ip.is_some_and(|ip| ip.is_loopback())
}

fn given<'a>(app: &App, desk: &AdminDesk, control: &ModelControl, form: &'a [(String, String)]) -> Outcome<Given<'a>> {
    let on = |k: &str| match field(form, k) {
        None => Ok(false),
        Some("on") => Ok(true),
        Some(_) => Err(not_asked(app, Refusal::BadForm)),
    };
    let g = Given {
        endpoint: field(form, "endpoint").unwrap_or("").trim_ascii(),
        model: field(form, "model").unwrap_or("").trim_ascii(),
        key: field(form, "api_key").map(str::trim_ascii).filter(|k| !k.is_empty()),
        plain_http: on("plain_http")?,
        allow_external: on("allow_external")?,
    };
    if g.allow_external && !control.takes.external_models {
        return Err(refuse(app, AdminRefusal::NotTaken));
    }
    let keyed = match g.key {
        Some(k) => {
            admin::is_model_key(k)
                && control.takes.model_keys
                && desk.settings.model_keys_dir.is_some()
                && may_carry_key(g.endpoint)
        }
        None => true,
    };
    if !keyed || !crate::model_control::is_endpoint_shape(g.endpoint) || !crate::model_control::is_model_name(g.model) {
        return Err(refuse(app, AdminRefusal::BadModel));
    }
    Ok(g)
}

/// The key kept for the address of the model in force: the one key that is used without being
/// typed again, and only for that address.
fn kept_key_sha(current: &Selection, endpoint: &str) -> Option<String> {
    match current {
        Selection::Custom(c) if c.endpoint == endpoint => c.key_sha256.clone(),
        _ => None,
    }
}

/// Remove the key files that no model uses any more, of each model whose newest change the
/// manager has decided: until then it may go back to the one before. What cannot be known now, or
/// removed, is left for the next time.
fn sweep_keys(app: &App, si: &SignInApp, desk: &AdminDesk) {
    let (Some(dir), Some(inbox)) = (&desk.settings.model_keys_dir, &si.settings.change_inbox) else { return };
    // What the manager says first: a request made after that is not decided, whatever it says.
    let Ok(control) = control(app) else { return };
    let Ok(asked) = crate::changes::newest_asked(inbox) else { return };
    if !control.takes.model_changes || !control.takes.model_keys {
        return;
    }
    let named: Vec<(Slot, Vec<String>)> = control
        .slots
        .iter()
        .filter(|s| s.available)
        .filter_map(|s| {
            let newest = asked.iter().find(|a| a.setting == s.slot.selection()).map(|a| a.seq);
            let decided =
                newest == s.last.as_ref().map(|l| l.seq) && s.last.as_ref().is_none_or(|l| l.outcome != "checking");
            let used = match Selection::parse(&s.selection).filter(|_| decided)? {
                Selection::Custom(c) => c.key_sha256.into_iter().collect(),
                _ => Vec::new(),
            };
            Some((s.slot, used))
        })
        .collect();
    match admin::prune_model_keys(dir, &named, std::time::SystemTime::now()) {
        Ok(pruned) if pruned.failed > 0 => tracing::warn!(count = pruned.failed, "model_keys_not_removed"),
        Ok(_) => {}
        Err(e) => tracing::warn!(code = e.code(), "model_keys_not_removed"),
    }
}

fn slot_of<'a>(app: &App, control: &'a ModelControl, form: &[(String, String)]) -> Outcome<&'a SlotNow> {
    let slot = field(form, "slot").and_then(Slot::from_id).ok_or_else(|| not_asked(app, Refusal::BadForm))?;
    control
        .slot(slot)
        .filter(|s| s.available && control.takes.model_changes)
        .ok_or_else(|| refuse(app, AdminRefusal::NotTaken))
}

pub(super) fn post_test(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        let s = session(app, form, &MODEL_KEYS)?;
        let home = home_of(app, form)?;
        let desk = desk(app, si)?;
        // Before any store is opened, and before anything is written.
        si.test_limit.take((app.api.clock)()).map_err(|wait| refuse_for(app, AdminRefusal::TooSoon, Some(wait)))?;
        unlocked(app, si, s)?;
        let control = control(app)?;
        let slot = slot_of(app, &control, form)?;
        let g = given(app, desk, &control, form)?;
        let tester = desk.tester.as_ref().ok_or_else(|| refuse(app, AdminRefusal::NotTaken))?;
        let kept = Selection::parse(&slot.selection).and_then(|current| kept_key_sha(&current, g.endpoint));
        let key = match (g.key, kept, &desk.settings.model_keys_dir) {
            (Some(k), _, _) => Some(zeroize::Zeroizing::new(k.to_owned())),
            (None, Some(sha), Some(dir)) => {
                Some(admin::read_model_key(dir, slot.slot, &sha).map_err(|e| refuse_error(app, e))?)
            }
            _ => None,
        };
        {
            let mut store = store(app, si)?;
            admin::authorize(
                &mut store,
                s,
                "admin_model_test",
                vec![("slot", spud_proto::Value::from(slot.slot.id()))],
            )
            .map_err(|e| refuse_error(app, e))?;
        }
        // The store is not held open while the model is tried.
        let test = ModelTest {
            endpoint: g.endpoint.to_owned(),
            model: g.model.to_owned(),
            key,
            plain_http: g.plain_http,
            allow_external: g.allow_external,
        };
        let found = tester(&test);
        // Only codes and a model's name, whatever answered.
        let served_model = found.served_model.filter(|m| crate::model_control::is_model_name(m));
        let error_code = found
            .error_code
            .map(|c| if crate::answers::is_about_code(&c) { c } else { "inference_transport_failed".to_owned() });
        let receipt = Receipt {
            slot: slot.slot,
            endpoint: test.endpoint,
            model: test.model,
            plain_http: test.plain_http,
            allow_external: test.allow_external,
            ok: found.ok,
            latency_ms: i64::try_from(found.latency_ms).unwrap_or(i64::MAX),
            served_model,
            error_code,
            at: (app.api.clock)().floor() as i64,
        };
        let mut store = store(app, si)?;
        admin::keep_receipt(&mut store, s, &receipt).map_err(|e| refuse_error(app, e))?;
        Ok(see_other(&home.slot_anchor(slot.slot), None))
    })())
}

pub(super) fn post_apply(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        let s = session(app, form, &MODEL_KEYS)?;
        let home = home_of(app, form)?;
        let desk = desk(app, si)?;
        unlocked(app, si, s)?;
        let control = control(app)?;
        let slot = slot_of(app, &control, form)?;
        let back = || see_other(&home.slot_anchor(slot.slot), None);
        let (Some(request_id), Some(inbox_path)) =
            (field(form, "request_id").filter(|r| crate::validate::is_request_id(r)), &si.settings.change_inbox)
        else {
            return Err(not_asked(app, Refusal::BadForm));
        };
        let mut inbox = ChangeInbox::open(inbox_path).map_err(|_| not_asked(app, Refusal::Unavailable))?;
        let kind = field(form, "kind").unwrap_or("");
        // What the form was drawn from: the choice in force, or for one that was sent before the
        // choice it then changed.
        let seen = inbox.request(request_id).map_err(|_| not_asked(app, Refusal::Unavailable))?;
        let old_value = seen.as_ref().map_or(slot.selection.as_str(), |(_, old)| old.as_str());
        if field(form, "old") != Some(Selection::tag(old_value).as_str()) {
            return Err(not_asked(app, if seen.is_some() { Refusal::Conflict } else { Refusal::Changed }));
        }
        let Some(current) = Selection::parse(old_value) else {
            return Err(not_asked(app, if seen.is_some() { Refusal::Conflict } else { Refusal::Unavailable }));
        };
        let mut typed = None;
        let chosen = match kind {
            "default" => Selection::Default,
            "profile" => {
                let id = field(form, "profile").unwrap_or("");
                let usable = control.profiles.iter().any(|p| p.id == id && p.slots.contains(&slot.slot));
                if !usable && seen.is_none() {
                    return Err(refuse(app, AdminRefusal::NotTaken));
                }
                Selection::Profile(id.to_owned())
            }
            "oauth" => {
                if !control.takes.external_models {
                    return Err(refuse(app, AdminRefusal::NotTaken));
                }
                let provider = field(form, "oauth_provider").map(str::trim_ascii).unwrap_or("");
                let model = field(form, "model").map(str::trim_ascii).unwrap_or("");
                if !crate::model_control::is_oauth_provider_id(provider) || !crate::model_control::is_model_name(model)
                {
                    return Err(refuse(app, AdminRefusal::BadModel));
                }
                if seen.is_none() && !control.oauth_providers.iter().any(|p| p.id == provider) {
                    return Err(refuse(app, AdminRefusal::NotTaken));
                }
                Selection::OAuth(OAuthModel { provider: provider.to_owned(), model: model.to_owned() })
            }
            "custom" => {
                let g = given(app, desk, &control, form)?;
                typed = g.key;
                Selection::Custom(CustomModel {
                    key_sha256: g.key.map(admin::key_sha256).or_else(|| kept_key_sha(&current, g.endpoint)),
                    endpoint: g.endpoint.to_owned(),
                    model: g.model.to_owned(),
                    plain_http: g.plain_http,
                    allow_external: g.allow_external,
                })
            }
            // A model that used the key goes back to the site's own; any other stays. The key's
            // file goes once the manager has settled that ([`sweep_keys`]).
            "clear_key" => match &current {
                Selection::Custom(c) if c.key_sha256.is_some() => Selection::Default,
                _ => current.clone(),
            },
            _ => return Err(not_asked(app, Refusal::BadForm)),
        };
        let keys = desk.settings.model_keys_dir.as_deref();
        if kind == "clear_key" && keys.is_none() {
            return Err(refuse(app, AdminRefusal::NotTaken));
        }
        let change = NewChange {
            setting: slot.slot.selection().to_owned(),
            old_value: old_value.to_owned(),
            new_value: chosen.code(),
            request_id: request_id.to_owned(),
        };
        if seen.is_some() {
            // A form sent twice asks once; another one under its id, or from another person, is
            // refused. Nothing is written either way, and no key is kept.
            return match inbox.record(&change, &s.actor, (app.api.clock)()) {
                Ok(_) => Ok(back()),
                Err(e) if e.code() == "request_conflict" => Err(not_asked(app, Refusal::Conflict)),
                Err(_) => Err(not_asked(app, Refusal::Unavailable)),
            };
        }
        if chosen == current {
            return Err(refuse(app, AdminRefusal::Same));
        }
        if change.check().is_err() {
            return Err(refuse(app, AdminRefusal::BadModel));
        }
        let auth = {
            let mut store = store(app, si)?;
            let what = vec![("slot", spud_proto::Value::from(slot.slot.id())), ("kind", spud_proto::Value::from(kind))];
            admin::authorize(&mut store, s, "admin_model_change", what).map_err(|e| refuse_error(app, e))?
        };
        // A key's file is there before the manager can be told of it, beside the one in use. That
        // one is never touched here: the manager may have to go back to it.
        let saved = match (typed, keys) {
            (Some(key), Some(dir)) => {
                Some((dir, admin::save_model_key(dir, slot.slot, key).map_err(|e| refuse_error(app, e))?))
            }
            _ => None,
        };
        if let Err(refused) = record(app, &mut inbox, &change, s, &auth) {
            // Not asked, so the key is not kept either: unless it was there before, the model in
            // force has it, or another form has asked for it meanwhile.
            let names = |code: &str, sha: &str| matches!(Selection::parse(code), Some(Selection::Custom(c)) if c.key_sha256.as_deref() == Some(sha));
            let asked = crate::changes::newest_asked(inbox_path).unwrap_or_default();
            let in_use = |sha: &str| {
                names(old_value, sha) || asked.iter().any(|a| a.setting == change.setting && names(&a.new_value, sha))
            };
            if let Some((dir, saved)) = saved
                && saved.new
                && !in_use(&saved.sha256)
                && let Err(e) = admin::remove_model_key(dir, slot.slot, &saved.sha256)
            {
                tracing::warn!(code = e.code(), "model_keys_not_removed");
            }
            return Err(refused);
        }
        sweep_keys(app, si, desk);
        Ok(back())
    })())
}

/// Hand the ids of the unlocks that ended to the manager, through the change inbox (Wave 30B
/// round 1, [`admin::relay_revocations`]), every one of them. Never fails what ended them: an id
/// not handed over yet stays queued for the next time. Returns whether none is left queued
/// (`true` without a change inbox).
pub(super) fn relay(si: &SignInApp, store: &mut crate::operator::OperatorStore) -> bool {
    let Some(path) = si.settings.change_inbox.as_deref() else { return true };
    match relay_all(store, path) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(code = e.code(), "admin_revocations_not_relayed");
            false
        }
    }
}

/// [`admin::relay_revocations`] until the queue is empty: `Err` while any id is left in it.
fn relay_all(store: &mut crate::operator::OperatorStore, path: &std::path::Path) -> Result<()> {
    for _ in 0..64 {
        if admin::relay_revocations(store, path)? < admin::RELAY_BATCH {
            return Ok(());
        }
    }
    Err(ConsoleError::operator_unavailable())
}

/// What a signed-in page of the admin settings does on the way: hand the manager any ended
/// unlock still queued, so an inbox that is back takes them at once. Opens the operator store for
/// writing only when something is queued; a failure keeps them queued and is not the page's.
pub(super) fn drain(app: &App, si: &SignInApp) {
    if si.settings.change_inbox.is_some()
        && admin::revocations_queued(&si.settings.operator_store).unwrap_or(false)
        && let Ok(mut store) = operator_store(app, si)
    {
        relay(si, &mut store);
    }
}

pub(super) fn record(
    app: &App,
    inbox: &mut ChangeInbox,
    change: &NewChange,
    s: &SignedIn,
    auth: &AdminAuth,
) -> Outcome<()> {
    // Any unlock ended since (a sign-out everywhere from the command line, a relay that failed)
    // reaches the manager before a new request does: while one cannot, nothing new is asked.
    let Some(si) = app.sign_in.as_deref() else { return Err(not_asked(app, Refusal::Unavailable)) };
    let mut store = operator_store(app, si).map_err(|_| not_asked(app, Refusal::Unavailable))?;
    if !relay(si, &mut store) {
        return Err(not_asked(app, Refusal::Unavailable));
    }
    drop(store);
    match inbox.record_unlocked(change, &s.actor, (app.api.clock)(), auth) {
        Ok(_) => Ok(()),
        Err(e) => Err(match e.code() {
            "request_conflict" => not_asked(app, Refusal::Conflict),
            "change_inbox_full" => not_asked(app, Refusal::Full),
            "admin_unlock_required" => refuse(app, AdminRefusal::Locked),
            "invalid_change" | "no_change" | "setting_not_changeable" => not_asked(app, Refusal::BadForm),
            _ => not_asked(app, Refusal::Unavailable),
        }),
    }
}

/// Whether the manager takes this switch now, from `old`.
fn check_switch(app: &App, setting: &str, old: &str, value: &str) -> Outcome<()> {
    let control = control(app)?;
    if !control.takes_switch(setting) {
        return Err(refuse(app, AdminRefusal::NotTaken));
    }
    if control.switch(setting).is_none_or(|s| s.code() != old) {
        return Err(not_asked(app, Refusal::Changed));
    }
    if old == value {
        return Err(not_asked(app, Refusal::BadForm));
    }
    Ok(())
}

/// The confirm step of a switch (GET): it writes nothing.
pub(super) fn switch_confirm(app: &App, si: &SignInApp, setting: &str, old: &str, value: &str) -> Response {
    settle((|| {
        if let Some(r) = may_not_change(app, si, (app.api.clock)()) {
            return Err(not_asked(app, r));
        }
        let Access::Session(s) = &app.access else { return Err(not_asked(app, Refusal::SignedOut)) };
        desk(app, si)?;
        unlocked(app, si, s)?;
        check_switch(app, setting, old, value)?;
        let rid = crate::phone::new_request_id().map_err(|_| not_asked(app, Refusal::Unavailable))?;
        let question = crate::views::admin::switch_question(setting, value == "on");
        let back = crate::views::settings::change_back(setting);
        let body = crate::views::settings::confirm_asking(question, setting, old, value, &s.csrf, &rid, &back);
        Ok(Html(phone_shell(app, "Change a setting", None, "settings", true, body)).into_response())
    })())
}

/// The POST of a switch, whose session and token `post_change` has checked.
pub(super) fn post_switch(
    app: &App,
    si: &SignInApp,
    s: &SignedIn,
    inbox_path: &std::path::Path,
    change: &NewChange,
) -> Response {
    settle((|| {
        desk(app, si)?;
        // A model is chosen by its own form only.
        if !crate::changes::SWITCHES.contains(&change.setting.as_str()) {
            return Err(not_asked(app, Refusal::BadForm));
        }
        unlocked(app, si, s)?;
        let mut inbox = ChangeInbox::open(inbox_path).map_err(|_| not_asked(app, Refusal::Unavailable))?;
        let seen = inbox.has_request(&change.request_id).map_err(|_| not_asked(app, Refusal::Unavailable))?;
        let back = crate::views::settings::change_back(&change.setting);
        if seen {
            // The same request again returns the first; another one under its id is refused.
            return match inbox.record(change, &s.actor, (app.api.clock)()) {
                Ok(_) => Ok(see_other(&back, None)),
                Err(_) => Err(not_asked(app, Refusal::Conflict)),
            };
        }
        check_switch(app, &change.setting, &change.old_value, &change.new_value)?;
        let auth = {
            let mut store = store(app, si)?;
            let what = vec![
                ("setting", spud_proto::Value::from(change.setting.as_str())),
                ("value", spud_proto::Value::from(change.new_value.as_str())),
            ];
            admin::authorize(&mut store, s, "admin_switch", what).map_err(|e| refuse_error(app, e))?
        };
        record(app, &mut inbox, change, s, &auth)?;
        Ok(see_other(&back, None))
    })())
}

/// What the manager's health record says of the two operating modes now.
pub(super) fn modes_now(app: &App) -> Option<crate::changes::ModesNow> {
    match app.views.live.as_ref()?.health() {
        crate::live::LiveReading::Available(h) => Some(crate::changes::ModesNow::from_health(&h)),
        _ => None,
    }
}

/// Switch sensor cases or alert notifications between trial and live (Wave 30B): a session of the
/// last 14 days, its token, exactly `setting` and `value`, a live admin unlock, the manager's
/// `allow_mode_switches`, and the value in force read from its health record as the old value.
/// Asked through the change inbox, written in the audit (`admin_mode_switch`); the manager checks
/// it again before it takes it. Closing rules and response actions are never switched here.
pub(super) fn post_mode(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        let s = session(app, form, &["setting", "value"])?;
        desk(app, si)?;
        let (Some(setting), Some(value)) = (field(form, "setting"), field(form, "value")) else {
            return Err(not_asked(app, Refusal::BadForm));
        };
        if !crate::changes::is_mode_setting(setting) || !crate::changes::is_mode_code(setting, value) {
            return Err(not_asked(app, Refusal::BadForm));
        }
        let inbox_path = si.settings.change_inbox.as_ref().ok_or_else(|| not_asked(app, Refusal::NotSetUp))?;
        unlocked(app, si, s)?;
        let modes = modes_now(app).ok_or_else(|| not_asked(app, Refusal::Unavailable))?;
        if !modes.switches_allowed {
            return Err(refuse(app, AdminRefusal::ModesOff));
        }
        let old = modes.code(setting).ok_or_else(|| refuse(app, AdminRefusal::NotTaken))?.to_owned();
        if old == value {
            return Err(refuse(app, AdminRefusal::Same));
        }
        if setting == crate::changes::PUBLICATION_ROLE && value == "live" && !modes.publishing {
            return Err(refuse(app, AdminRefusal::NoPhone));
        }
        let request_id = crate::phone::new_request_id().map_err(|_| not_asked(app, Refusal::Unavailable))?;
        let change = NewChange { setting: setting.to_owned(), old_value: old, new_value: value.to_owned(), request_id };
        change.check().map_err(|_| not_asked(app, Refusal::BadForm))?;
        let auth = {
            let mut store = store(app, si)?;
            let what = vec![
                ("setting", spud_proto::Value::from(setting)),
                ("from", spud_proto::Value::from(change.old_value.as_str())),
                ("to", spud_proto::Value::from(value)),
            ];
            admin::authorize(&mut store, s, "admin_mode_switch", what).map_err(|e| refuse_error(app, e))?
        };
        let mut inbox = ChangeInbox::open(inbox_path).map_err(|_| not_asked(app, Refusal::Unavailable))?;
        record(app, &mut inbox, &change, s, &auth)?;
        Ok(see_other(crate::views::settings::MODE_ANCHOR, None))
    })())
}

/// The Settings page with the admin settings on it.
pub(super) fn settings_page_live(
    app: &App,
    si: &SignInApp,
    desk: &AdminDesk,
    view: &crate::views::settings::SettingsView<'_>,
    asked: Option<&[crate::changes::Asked]>,
    now: f64,
    parts: &crate::views::settings::PageParts,
) -> maud::Markup {
    use crate::views::settings::{ModeAccess, ModeCard};
    let state: Option<AdminState>;
    if let Access::Session(_) = &app.access {
        drain(app, si);
    }
    let who = match &app.access {
        Access::Session(s) if !s.may_answer(now) => {
            // Too old for an admin change, and still lockable while it has an unlock.
            let held = admin::state(&si.settings.operator_store, &s.token, now).is_ok_and(|st| st.unlocked.is_some());
            Who::Stale(held.then_some(s.csrf.as_str()))
        }
        Access::Session(s) => {
            state = admin::state(&si.settings.operator_store, &s.token, now).ok();
            if state.as_ref().is_some_and(|st| st.unlocked.is_some()) {
                sweep_keys(app, si, desk);
            }
            Who::Session { csrf: s.csrf.as_str(), state: state.as_ref() }
        }
        _ => Who::SignedOut,
    };
    let control = app
        .views
        .live
        .as_ref()
        .map_or(crate::live::LiveReading::Unavailable(crate::model_control::NOT_SUPPLIED), |l| l.model_control());
    let page = AdminPage {
        settings: &desk.settings,
        who,
        control: &control,
        asked,
        tester: desk.tester.is_some(),
        now,
        home: Home::Settings,
    };
    let access = match who {
        Who::SignedOut => ModeAccess::SignedOut,
        Who::Stale(_) => ModeAccess::Stale,
        Who::Session { .. } if si.settings.change_inbox.is_none() => ModeAccess::Off,
        Who::Session { csrf, state } if state.is_some_and(|st| st.unlocked.is_some()) => ModeAccess::Unlocked(csrf),
        Who::Session { .. } => ModeAccess::Locked,
        Who::Preview(_) => ModeAccess::Preview,
    };
    let modes = modes_now(app);
    let card = ModeCard { modes: modes.as_ref(), access, asked, now };
    let queued = view.query.admin_lock_queued && !matches!(who, Who::SignedOut);
    maud::html! {
        @if queued { (crate::views::admin::lock_queued_notice()) }
        (crate::views::settings::render_page(view, Some(&page), Some(&card), parts))
    }
}

/// The demo's Settings page: the same parts, from a sample, with nothing to press.
pub(super) fn settings_page_sample(
    view: &crate::views::settings::SettingsView<'_>,
    sample: ModelControl,
    now: f64,
    parts: &crate::views::settings::PageParts,
) -> maud::Markup {
    let named = || Some(std::path::PathBuf::from("/"));
    let settings = admin::AdminSettings {
        key_file: named(),
        totp_file: named(),
        ssh_keys_file: named(),
        model_keys_dir: named(),
        ..admin::AdminSettings::default()
    };
    let at = now.floor() as i64;
    let state = AdminState {
        unlocked: Some(AdminAuth {
            method: admin::Method::Totp,
            unlocked_at: at - 120,
            expires: at - 120 + crate::phone::VIEW_SECONDS as i64,
            unlock_id: crate::admin::SAMPLE_UNLOCK_ID.into(),
            signed_in_at: at - 120,
        }),
        ..AdminState::default()
    };
    let control = crate::live::LiveReading::Available(sample);
    let page = AdminPage {
        settings: &settings,
        who: Who::Preview(&state),
        control: &control,
        asked: None,
        tester: true,
        now,
        home: Home::Settings,
    };
    let modes = crate::changes::ModesNow {
        cases: Some("shadow".into()),
        role: Some("trial".into()),
        publishing: true,
        switches_allowed: true,
    };
    let card = crate::views::settings::ModeCard {
        modes: Some(&modes),
        access: crate::views::settings::ModeAccess::Preview,
        asked: None,
        now,
    };
    crate::views::settings::render_page(view, Some(&page), Some(&card), parts)
}

/// The admin parts of a page for whoever looks now: the live console's own, the demo's sample of
/// them with nothing to press, or none on a console that has neither.
pub(super) fn with_admin_page<T>(
    app: &App,
    home: Home,
    asked: Option<&[crate::changes::Asked]>,
    now: f64,
    draw: impl FnOnce(Option<&AdminPage<'_>>) -> T,
) -> T {
    if app.pages != CasePageMode::LiveShadow {
        let Some(sample) = app.views.settings.admin_sample() else { return draw(None) };
        let named = || Some(std::path::PathBuf::from("/"));
        let settings = admin::AdminSettings {
            key_file: named(),
            totp_file: named(),
            ssh_keys_file: named(),
            model_keys_dir: named(),
            ..admin::AdminSettings::default()
        };
        let at = now.floor() as i64;
        let state = AdminState {
            unlocked: Some(AdminAuth {
                method: admin::Method::Totp,
                unlocked_at: at - 120,
                expires: at - 120 + crate::phone::VIEW_SECONDS as i64,
                unlock_id: crate::admin::SAMPLE_UNLOCK_ID.into(),
                signed_in_at: at - 120,
            }),
            ..AdminState::default()
        };
        let control = crate::live::LiveReading::Available(sample);
        return draw(Some(&AdminPage {
            settings: &settings,
            who: Who::Preview(&state),
            control: &control,
            asked: None,
            tester: true,
            now,
            home,
        }));
    }
    let none = admin::AdminSettings::default();
    let si = app.sign_in.as_deref();
    let desk = si.and_then(|si| si.admin.as_ref());
    let state: Option<AdminState>;
    let who = match (&app.access, si) {
        (Access::Session(s), si) if !s.may_answer(now) => {
            let held = si.is_some_and(|si| {
                admin::state(&si.settings.operator_store, &s.token, now).is_ok_and(|st| st.unlocked.is_some())
            });
            Who::Stale(held.then_some(s.csrf.as_str()))
        }
        (Access::Session(s), Some(si)) => {
            state = admin::state(&si.settings.operator_store, &s.token, now).ok();
            if let Some(desk) = desk
                && state.as_ref().is_some_and(|st| st.unlocked.is_some())
            {
                sweep_keys(app, si, desk);
            }
            Who::Session { csrf: s.csrf.as_str(), state: state.as_ref() }
        }
        _ => Who::SignedOut,
    };
    let control = app
        .views
        .live
        .as_ref()
        .map_or(crate::live::LiveReading::Unavailable(crate::model_control::NOT_SUPPLIED), |l| l.model_control());
    draw(Some(&AdminPage {
        settings: desk.map_or(&none, |d| &d.settings),
        who,
        control: &control,
        asked,
        tester: desk.is_some_and(|d| d.tester.is_some()),
        now,
        home,
    }))
}

#[cfg(test)]
#[path = "../admin_server_tests.rs"]
mod tests;
