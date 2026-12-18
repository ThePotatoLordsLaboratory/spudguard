//! The updates status page (`/updates`): a pure, read-only view of one recorded
//! `spudguard.update-status.v1` snapshot written by `spudctl update check` or `spudctl update apply`.
//!
//! Rules:
//! - Pure: bytes and the time in, inert HTML out. No I/O, no network, no form, no control.
//! - Fail closed: canonical JSON only, unknown or absent members refused, strict grammar on
//!   versions, target triples, key fingerprints, UTC windows, and error codes.
//! - Authority is always `"none"`. The page never triggers a check, download, or restart.
//! - Green (`Tone::Ok`) appears only when the snapshot is recent, up to date, and not rolled back.

use maud::{Markup, html};
use serde::Deserialize;
use spud_proto::strict::Limits;

use crate::bounded_json::{nullable, parse_canonical};
use crate::logic::{Tone, format_time};
use crate::views::{badge, card, kv, notice};

/// Expected schema identifier for update status snapshots.
pub const UPDATE_STATUS_SCHEMA: &str = "spudguard.update-status.v1";
/// Maximum accepted snapshot size (64 KiB).
pub const MAX_UPDATE_STATUS_JSON_BYTES: usize = 64 * 1024;
/// Strict JSON limits for `spudguard.update-status.v1`.
pub const UPDATE_STATUS_JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_UPDATE_STATUS_JSON_BYTES,
    max_depth: 4,
    max_string_bytes: 128,
    max_container_items: 32,
    max_total_values: 64,
    allow_floats: false,
};
const MAX_TIME_S: i64 = 253_402_300_799;

/// Page title when shown or refused.
pub const TITLE: &str = "Updates";

const FORMAT: &str = "update_status_format";
const UNSUPPORTED: &str = "update_status_unsupported";
const AUTHORITY: &str = "update_status_claims_authority";
const CONTRADICTION: &str = "update_status_contradiction";

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Channel {
    Stable,
    Prerelease,
}

impl Channel {
    const fn words(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Prerelease => "prerelease (opt-in)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Profile {
    Manager,
    Sensor,
    Full,
}

impl Profile {
    const fn words(self) -> &'static str {
        match self {
            Profile::Manager => "manager",
            Profile::Sensor => "sensor",
            Profile::Full => "full",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LastResult {
    UpToDate,
    UpdateAvailable,
    Applied,
    RehearsalFailed,
    RolledBack,
    RollbackIncomplete,
}

impl LastResult {
    const fn words(self) -> &'static str {
        match self {
            LastResult::UpToDate => "Up to date",
            LastResult::UpdateAvailable => "Update available",
            LastResult::Applied => "Applied",
            LastResult::RehearsalFailed => "Upgrade rehearsal failed",
            LastResult::RolledBack => "Rolled back automatically",
            LastResult::RollbackIncomplete => "Rollback needs operator attention",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpdateStatus {
    schema: String,
    authority: String,
    current_version: String,
    #[serde(deserialize_with = "nullable")]
    latest_version: Option<String>,
    update_available: bool,
    channel: Channel,
    profile: Profile,
    auto_update_enabled: bool,
    #[serde(deserialize_with = "nullable")]
    maintenance_window_utc: Option<String>,
    target: String,
    signing_key_fingerprint: String,
    checked_at: i64,
    #[serde(deserialize_with = "nullable")]
    last_applied_version: Option<String>,
    #[serde(deserialize_with = "nullable")]
    last_applied_at: Option<i64>,
    last_result: LastResult,
    rolled_back: bool,
    #[serde(deserialize_with = "nullable")]
    error_code: Option<String>,
}

/// Validated, immutable update status snapshot ready for rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateStatusReport {
    current_version: String,
    latest_version: Option<String>,
    update_available: bool,
    channel: Channel,
    profile: Profile,
    auto_update_enabled: bool,
    maintenance_window_utc: Option<String>,
    target: String,
    signing_key_fingerprint: String,
    checked_at: u64,
    last_applied_version: Option<String>,
    last_applied_at: Option<u64>,
    last_result: LastResult,
    rolled_back: bool,
    error_code: Option<String>,
}

impl UpdateStatusReport {
    /// Timestamp when the status snapshot was recorded (Unix seconds), or `None` if zero.
    pub fn checked_at(&self) -> Option<u64> {
        (self.checked_at > 0).then_some(self.checked_at)
    }
}

fn is_valid_version(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix('v') else {
        return false;
    };
    if rest.is_empty() || rest.len() > 63 || rest.contains('+') {
        return false;
    }
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (rest, None),
    };
    let mut parts = core.split('.');
    let valid_num = |part: Option<&str>| {
        part.is_some_and(|s| {
            !s.is_empty()
                && s.len() <= 10
                && s.bytes().all(|b| b.is_ascii_digit())
                && (s.len() == 1 || !s.starts_with('0'))
        })
    };
    if !valid_num(parts.next()) || !valid_num(parts.next()) || !valid_num(parts.next()) || parts.next().is_some() {
        return false;
    }
    if let Some(p) = pre {
        if p.is_empty() {
            return false;
        }
        for ident in p.split('.') {
            if ident.is_empty() || !ident.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return false;
            }
        }
    }
    true
}

fn is_valid_target(raw: &str) -> bool {
    matches!(raw, "x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu")
}

fn is_valid_fingerprint(raw: &str) -> bool {
    let Some(b64) = raw.strip_prefix("SHA256:") else {
        return false;
    };
    b64.len() == 43 && b64.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
}

fn is_valid_window(raw: &str) -> bool {
    let Some((a, b)) = raw.split_once('-') else {
        return false;
    };
    let parse = |s: &str| -> Option<u16> {
        let (hh, mm) = s.split_once(':')?;
        if hh.len() != 2 || mm.len() != 2 {
            return None;
        }
        let h: u16 = hh.parse().ok()?;
        let m: u16 = mm.parse().ok()?;
        (h < 24 && m < 60).then_some(h * 60 + m)
    };
    matches!((parse(a), parse(b)), (Some(s), Some(e)) if s != e)
}

fn is_valid_code(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 64 && raw.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Strictly parse and validate canonical `spudguard.update-status.v1` bytes.
pub fn parse(bytes: &[u8]) -> Result<UpdateStatusReport> {
    let val = parse_canonical(bytes, &UPDATE_STATUS_JSON_LIMITS).ok_or(FORMAT)?;
    let raw: RawUpdateStatus = serde_json::from_value(val).map_err(|_| FORMAT)?;
    if raw.schema != UPDATE_STATUS_SCHEMA {
        return Err(UNSUPPORTED);
    }
    if raw.authority != "none" {
        return Err(AUTHORITY);
    }
    if !is_valid_version(&raw.current_version)
        || raw.latest_version.as_deref().is_some_and(|v| !is_valid_version(v))
        || raw.last_applied_version.as_deref().is_some_and(|v| !is_valid_version(v))
        || !is_valid_target(&raw.target)
        || !is_valid_fingerprint(&raw.signing_key_fingerprint)
        || raw.maintenance_window_utc.as_deref().is_some_and(|w| !is_valid_window(w))
        || raw.error_code.as_deref().is_some_and(|c| !is_valid_code(c))
        || raw.checked_at < 0
        || raw.checked_at > MAX_TIME_S
        || raw.last_applied_at.is_some_and(|t| !(0..=MAX_TIME_S).contains(&t))
    {
        return Err(FORMAT);
    }
    let rollback_result = matches!(raw.last_result, LastResult::RolledBack | LastResult::RollbackIncomplete);
    if raw.rolled_back != rollback_result {
        return Err(CONTRADICTION);
    }
    if raw.last_result == LastResult::Applied && raw.last_applied_version.is_none() {
        return Err(CONTRADICTION);
    }
    Ok(UpdateStatusReport {
        current_version: raw.current_version,
        latest_version: raw.latest_version,
        update_available: raw.update_available,
        channel: raw.channel,
        profile: raw.profile,
        auto_update_enabled: raw.auto_update_enabled,
        maintenance_window_utc: raw.maintenance_window_utc,
        target: raw.target,
        signing_key_fingerprint: raw.signing_key_fingerprint,
        checked_at: u64::try_from(raw.checked_at).map_err(|_| FORMAT)?,
        last_applied_version: raw.last_applied_version,
        last_applied_at: match raw.last_applied_at {
            Some(t) => Some(u64::try_from(t).map_err(|_| FORMAT)?),
            None => None,
        },
        last_result: raw.last_result,
        rolled_back: raw.rolled_back,
        error_code: raw.error_code,
    })
}

/// Render a validated update status snapshot as read-only HTML.
pub fn render(report: &UpdateStatusReport, _now: f64, recent: bool) -> Markup {
    let status_tone = match report.last_result {
        LastResult::RolledBack | LastResult::RollbackIncomplete | LastResult::RehearsalFailed => Tone::Bad,
        LastResult::UpdateAvailable => Tone::Warn,
        LastResult::UpToDate | LastResult::Applied if recent && !report.update_available => Tone::Ok,
        LastResult::UpToDate | LastResult::Applied => Tone::Info,
    };
    let latest_text = report.latest_version.as_deref().unwrap_or("Not recorded");
    let auto_text = if report.auto_update_enabled { "Enabled (opt-in)" } else { "Off (manual updates only)" };
    let window_text = report.maintenance_window_utc.as_deref().unwrap_or("Not set");
    let checked_text =
        if report.checked_at > 0 { format_time(Some(report.checked_at as f64)) } else { "Not recorded".to_owned() };
    let applied_text = match (&report.last_applied_version, report.last_applied_at) {
        (Some(ver), Some(ts)) if ts > 0 => format!("{ver} at {}", format_time(Some(ts as f64))),
        (Some(ver), _) => ver.clone(),
        _ => "None recorded".to_owned(),
    };

    let release_rows = vec![
        ("Installed version", html! { code { (report.current_version) } }),
        ("Latest reported version", html! { code { (latest_text) } }),
        ("Status", badge(status_tone, report.last_result.words())),
        ("Channel", html! { (report.channel.words()) }),
        ("Profile", html! { (report.profile.words()) }),
        ("Target", html! { code { (report.target) } }),
        ("Last checked", html! { (checked_text) }),
    ];

    let mut policy_rows = vec![
        ("Configured signing key", html! { code { (report.signing_key_fingerprint) } }),
        ("Auto-update", html! { (auto_text) }),
        ("Maintenance window (UTC)", html! { (window_text) }),
        ("Last applied", html! { (applied_text) }),
    ];
    if let Some(code) = &report.error_code {
        policy_rows.push(("Last failure code", html! { code { (code) } }));
    }

    html! {
        @if !recent {
            (notice(
                Tone::Warn,
                "This update check is old.",
                "The recorded status file is older than the freshness limit. Run spudctl update check on the host to refresh it."
            ))
        }
        @if report.last_result == LastResult::RollbackIncomplete {
            (notice(
                Tone::Bad,
                "Recovery is incomplete.",
                "The last update failed and SpudGuard could not confirm that all binaries and services returned to normal. Inspect the host over SSH before retrying."
            ))
        } @else if report.rolled_back || report.last_result == LastResult::RolledBack {
            (notice(
                Tone::Bad,
                "The last update rolled back.",
                "A restarted service failed health verification after the binary swap, so the previous binaries were restored."
            ))
        } @else if report.last_result == LastResult::RehearsalFailed {
            (notice(
                Tone::Bad,
                "The last upgrade rehearsal failed.",
                "Pre-apply upgrade rehearsal refused the candidate release before any live binary was changed."
            ))
        } @else if report.update_available {
            (notice(
                Tone::Warn,
                if recent { "A newer version was reported." } else { "A newer version was reported at the last check." },
                "Review the release notes and run spudctl update apply from the host when ready; signatures and SHA-256 hashes are verified before any binary changes."
            ))
        }

        (card("Release status", Some("Recorded release check and installed version from the status file."), kv(release_rows)))

        (card("Signing trust and auto-update policy", Some("Every apply verifies Ed25519 SSHSIG signatures and per-binary SHA-256 hashes in-process before swapping binaries."), kv(policy_rows)))

        (card("Operator commands", Some("This page is read-only. Updates are checked and applied on the host with spudctl."), html! {
            ul {
                li { "Check for a newer release: " code { "spudctl update check --config /etc/spudguard/update.toml" } }
                li { "Preview an update plan (dry run): " code { "spudctl update apply --config /etc/spudguard/update.toml" } }
                li { "Apply a verified signed update: " code { "spudctl update apply --config /etc/spudguard/update.toml --apply" } }
                li { "Upgrade sensors one machine at a time: " code { "spudctl fleet upgrade --list /etc/spudguard/fleet.toml --machine <machine> --apply" } }
            }
        }))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{Value, json};

    pub(crate) fn sample(checked_at: u64, available: bool) -> Value {
        json!({
            "authority": "none",
            "auto_update_enabled": false,
            "channel": "stable",
            "checked_at": checked_at,
            "current_version": "v1.0.2",
            "error_code": null,
            "last_applied_at": null,
            "last_applied_version": null,
            "last_result": if available { "update_available" } else { "up_to_date" },
            "latest_version": if available { "v1.0.3" } else { "v1.0.2" },
            "maintenance_window_utc": "03:00-05:00",
            "profile": "manager",
            "rolled_back": false,
            "schema": UPDATE_STATUS_SCHEMA,
            "signing_key_fingerprint": "SHA256:uqQuaZpOU9Es7+fbj4szjeHa8EI5xEqocFLH1wDvLO4",
            "target": "x86_64-unknown-linux-gnu",
            "update_available": available
        })
    }

    #[test]
    fn valid_snapshot_parses_and_renders_recent_vs_stale_honestly() {
        let bytes = serde_json::to_vec(&sample(1_700_000_140, false)).unwrap();
        let report = parse(&bytes).unwrap();
        assert_eq!(report.checked_at(), Some(1_700_000_140));
        let fresh = render(&report, 1_700_000_200.0, true).into_string();
        assert!(fresh.contains("tone-ok") && fresh.contains("v1.0.2") && fresh.contains("Off (manual updates only)"));
        let stale = render(&report, 1_700_200_000.0, false).into_string();
        assert!(!stale.contains("tone-ok"));
    }

    #[test]
    fn tampered_or_contradictory_snapshots_are_refused() {
        let mut bad_auth = sample(1_700_000_140, false);
        bad_auth["authority"] = json!("admin");
        assert_eq!(parse(&serde_json::to_vec(&bad_auth).unwrap()).unwrap_err(), AUTHORITY);

        let mut bad_rb = sample(1_700_000_140, false);
        bad_rb["rolled_back"] = json!(true);
        assert_eq!(parse(&serde_json::to_vec(&bad_rb).unwrap()).unwrap_err(), CONTRADICTION);

        let mut bad_ver = sample(1_700_000_140, false);
        bad_ver["current_version"] = json!("<script>alert(1)</script>");
        assert_eq!(parse(&serde_json::to_vec(&bad_ver).unwrap()).unwrap_err(), FORMAT);

        let mut extra = sample(1_700_000_140, false);
        extra["extra"] = json!(true);
        assert_eq!(parse(&serde_json::to_vec(&extra).unwrap()).unwrap_err(), FORMAT);
    }
}
