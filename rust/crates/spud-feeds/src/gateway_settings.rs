//! The gateway's settings, read once a day through the existing read-only controller
//! integration ([`crate::controller`], pinned TLS, `GET` only).
//!
//! **What is read** (three fixed lists of the controller's classic interface, see
//! [`crate::controller::SettingsPath`]):
//! - `rest/portforward`: each forward's name, whether it is on, protocol, outside port(s),
//!   inside port(s), inside address, allowed source and WAN interface;
//! - `get/setting`: UPnP on or off (`usg.upnp_enabled`), the intrusion-prevention mode
//!   (`ips.ips_mode`), and remote management (`super_cloudaccess.enabled`) where the controller
//!   carries it;
//! - `rest/networkconf`: each WAN's IPv6 mode (`wan_type_v6`); WAN IPv6 is on when any WAN's
//!   mode is not `disabled`.
//!
//! A field the answer does not carry, or a list that cannot be read, is `null` (unknown) and its
//! part's code is recorded in `parts`; nothing is guessed. Names and the source text follow
//! [`crate::device_text`]: bounded, and control, direction and invisible characters replaced by
//! U+FFFD and counted (`text_replaced`, `text_cut` in the status).
//!
//! **What is written** (`spudguard.gateway-settings.v1`, its own output file): one `settings`
//! record per read (by default once a day), and a `change` record when a known value differs
//! from the last known one (`field`, `old`, `new`; a forward added or removed is one change each,
//! an edited forward is a removal and an addition). A value that becomes unknown is not a change;
//! the last known value stays the baseline. The baseline is kept in the fetcher's private state
//! directory ([`STATE_FILE`]).
//!
//! **Readers.** A new record type: today's `spud-ingest` and `spudd` do not read it.

use crate::controller::{Controller, ControllerConfig, SettingsList, SettingsPath, classic_data, is_site_name};
use crate::output::Appender;
use serde::{Deserialize, Serialize};
use spud_proto::{Map, Value, canonical, strict};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "spudguard.gateway-settings.v1";
pub const STATE_FILE: &str = "gateway-settings.json";
pub const STATE_FORMAT: &str = "spudguard.gateway-settings-state";
pub const STATE_VERSION: u32 = 1;
const MAX_STATE_BYTES: u64 = 1024 * 1024;
/// Most forwards kept.
pub const MAX_FORWARDS: usize = 128;
/// Largest output line.
pub const MAX_LINE: usize = 128 * 1024;
/// After a read where nothing could be read, the next try waits at least this long.
pub const RETRY_SECS: f64 = 900.0;
/// The compared fields, in record order.
pub const FIELDS: [&str; 6] = ["forwards", "ips_mode", "remote_management", "upnp", "wan_ipv6", "wan_ipv6_modes"];

fn default_site() -> String {
    "default".into()
}
fn default_interval() -> u64 {
    86_400
}

/// `gateway_settings` in the fetcher's configuration; nothing runs without it.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewaySettingsConfig {
    /// The records file (group-readable, like the fetcher's document file).
    pub output: PathBuf,
    /// The controller's classic site name.
    #[serde(default = "default_site")]
    pub site_name: String,
    /// Seconds between reads (3600 to 604800).
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
}

impl GatewaySettingsConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        let bytes = self.output.as_os_str().as_encoded_bytes();
        if !self.output.is_absolute() || bytes.iter().any(|b| *b == 0 || *b == b'\n') || self.output.file_name().is_none() {
            return Err("config_path_not_absolute");
        }
        if !is_site_name(&self.site_name) {
            return Err("config_gateway_site_invalid");
        }
        if !(3600..=604_800).contains(&self.interval_secs) {
            return Err("config_gateway_interval_out_of_range");
        }
        Ok(())
    }
}

// --- reading answers -------------------------------------------------------------------------

fn text(v: Option<&Value>, max: usize) -> Value {
    v.and_then(Value::as_str).map_or(Value::Null, |s| crate::device_text::clean(s, max).into())
}

fn ident(v: Option<&Value>, max: usize) -> Value {
    match v.and_then(Value::as_str) {
        Some(s) if !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) => {
            s.into()
        }
        _ => Value::Null,
    }
}

/// Ports as the controller writes them: digits, `,` and `-` (a list or a range), at most 64.
fn ports(v: Option<&Value>) -> Value {
    match v {
        Some(Value::String(s)) if !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_digit() || b == b',' || b == b'-') => {
            s.as_str().into()
        }
        Some(n @ Value::Number(_)) => spud_ingest::py::int_in(Some(n), 0, 65_535).map_or(Value::Null, |p| p.to_string().into()),
        _ => Value::Null,
    }
}

fn boolean(v: Option<&Value>) -> Value {
    v.and_then(Value::as_bool).map_or(Value::Null, Value::Bool)
}

/// One forward, with only the kept fields.
fn forward(m: &Map) -> Value {
    let mut f = Map::new();
    f.insert("name".into(), text(m.get("name"), 128));
    f.insert("enabled".into(), boolean(m.get("enabled")));
    f.insert("protocol".into(), ident(m.get("proto"), 16));
    f.insert("outside_port".into(), ports(m.get("dst_port")));
    f.insert("inside_port".into(), ports(m.get("fwd_port")));
    let inside = m.get("fwd").and_then(Value::as_str).and_then(spud_ingest::netaddr::normalize_ip);
    f.insert("inside_address".into(), inside.map_or(Value::Null, Value::from));
    f.insert("source".into(), text(m.get("src"), 64));
    f.insert("interface".into(), ident(m.get("pfwd_interface"), 16));
    Value::Object(f)
}

/// The forwards list, sorted by its canonical form (so order on the controller is no change).
pub fn forwards(answer: &Value) -> Result<Value, &'static str> {
    let data = classic_data(answer)?;
    let mut items: Vec<(Vec<u8>, Value)> = Vec::new();
    for e in data {
        let m = e.as_object().ok_or("controller_settings_invalid")?;
        let f = forward(m);
        items.push((canonical::to_vec(&f), f));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    if items.len() > MAX_FORWARDS {
        return Err("controller_settings_invalid");
    }
    Ok(Value::Array(items.into_iter().map(|(_, v)| v).collect()))
}

/// From `get/setting`: (`upnp`, `ips_mode`, `remote_management`), each unknown when absent.
pub fn settings(answer: &Value) -> Result<(Value, Value, Value), &'static str> {
    let data = classic_data(answer)?;
    let (mut upnp, mut ips, mut remote) = (Value::Null, Value::Null, Value::Null);
    for e in data {
        let m = e.as_object().ok_or("controller_settings_invalid")?;
        match m.get("key").and_then(Value::as_str) {
            Some("usg") => upnp = boolean(m.get("upnp_enabled")),
            Some("ips") => ips = ident(m.get("ips_mode"), 32),
            Some("super_cloudaccess") => remote = boolean(m.get("enabled")),
            _ => {}
        }
    }
    Ok((upnp, ips, remote))
}

/// From `rest/networkconf`: (`wan_ipv6`, `wan_ipv6_modes`). On when any WAN's mode is known and
/// not `disabled`; off when every WAN's mode is known and `disabled`; unknown otherwise.
pub fn wan_ipv6(answer: &Value) -> Result<(Value, Value), &'static str> {
    let data = classic_data(answer)?;
    let mut modes = Map::new();
    let mut unknown = false;
    for e in data {
        let m = e.as_object().ok_or("controller_settings_invalid")?;
        if m.get("purpose").and_then(Value::as_str) != Some("wan") {
            continue;
        }
        let mut name = match text(m.get("name"), 64) {
            Value::String(s) if !s.is_empty() => s,
            _ => format!("wan-{}", modes.len() + 1),
        };
        let mode = ident(m.get("wan_type_v6"), 32);
        unknown |= mode.is_null();
        // Two WANs of one name are two entries: the later must not hide the earlier one's mode.
        if modes.contains_key(&name) {
            let base = name;
            name = (2..).map(|n| format!("{base} ({n})")).find(|n| !modes.contains_key(n)).unwrap_or_default();
        }
        modes.insert(name, mode);
    }
    if modes.is_empty() {
        return Ok((Value::Null, Value::Null));
    }
    let on = modes.values().any(|v| v.as_str().is_some_and(|s| s != "disabled"));
    let state = if on {
        Value::Bool(true)
    } else if unknown {
        Value::Null
    } else {
        Value::Bool(false)
    };
    Ok((state, Value::Object(modes)))
}

/// One read's values (`null` = unknown) and each part's code (`ok` or a failure).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reading {
    pub values: BTreeMap<&'static str, Value>,
    pub parts: BTreeMap<&'static str, &'static str>,
    /// Characters of device-chosen text replaced, and texts cut ([`crate::device_text`]).
    pub text_replaced: u64,
    pub text_cut: u64,
}

impl Reading {
    /// Build from the three answers (or their failure codes).
    pub fn from_answers(
        forwards_answer: Result<Value, &'static str>,
        settings_answer: Result<Value, &'static str>,
        networks_answer: Result<Value, &'static str>,
    ) -> Self {
        let mut r = Reading::default();
        let _ = crate::device_text::take_counts();
        for f in FIELDS {
            r.values.insert(f, Value::Null);
        }
        match forwards_answer.and_then(|a| forwards(&a)) {
            Ok(v) => {
                r.values.insert("forwards", v);
                r.parts.insert("portforward", "ok");
            }
            Err(e) => {
                r.parts.insert("portforward", e);
            }
        }
        match settings_answer.and_then(|a| settings(&a)) {
            Ok((upnp, ips, remote)) => {
                r.values.insert("upnp", upnp);
                r.values.insert("ips_mode", ips);
                r.values.insert("remote_management", remote);
                r.parts.insert("setting", "ok");
            }
            Err(e) => {
                r.parts.insert("setting", e);
            }
        }
        match networks_answer.and_then(|a| wan_ipv6(&a)) {
            Ok((state, modes)) => {
                r.values.insert("wan_ipv6", state);
                r.values.insert("wan_ipv6_modes", modes);
                r.parts.insert("networkconf", "ok");
            }
            Err(e) => {
                r.parts.insert("networkconf", e);
            }
        }
        (r.text_replaced, r.text_cut) = crate::device_text::take_counts();
        r
    }

    pub fn anything_read(&self) -> bool {
        self.parts.values().any(|p| *p == "ok")
    }
}

// --- baseline and changes --------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Known {
    /// The value's canonical JSON text.
    pub value: String,
    pub observed_at: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsState {
    pub format: String,
    pub version: u32,
    pub last_read: Option<f64>,
    pub last_attempt: Option<f64>,
    pub reads: u64,
    pub failures: u64,
    pub changes_written: u64,
    pub baseline: BTreeMap<String, Known>,
}

impl SettingsState {
    pub fn fresh() -> Self {
        SettingsState { format: STATE_FORMAT.into(), version: STATE_VERSION, ..Default::default() }
    }

    pub fn load(path: &Path) -> Result<Self, &'static str> {
        let bytes = match spud_store::fs::read_private_file_bounded(path, MAX_STATE_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
            Ok(b) => b,
            Err(spud_store::StoreError::Missing) => return Ok(Self::fresh()),
            Err(_) => return Err("gateway_state_invalid"),
        };
        let s: SettingsState = serde_json::from_slice(&bytes).map_err(|_| "gateway_state_invalid")?;
        if s.format != STATE_FORMAT || s.version != STATE_VERSION || s.baseline.keys().any(|k| !FIELDS.contains(&k.as_str())) {
            return Err("gateway_state_invalid");
        }
        Ok(s)
    }

    pub fn save(&self, path: &Path) -> Result<(), &'static str> {
        let bytes = serde_json::to_vec(self).map_err(|_| "gateway_state_save_failed")?;
        spud_store::fs::write_private_file_atomic(path, &bytes).map_err(|_| "gateway_state_save_failed")
    }

    /// Count one failed read. Saturates (Wave 6V F3).
    fn count_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
    }

    /// Whether a read is due at `now`.
    pub fn due(&self, now: f64, interval_secs: u64) -> bool {
        let read_due = self.last_read.is_none_or(|t| now - t >= interval_secs as f64 || now < t);
        let retry_due = self.last_attempt.is_none_or(|t| now - t >= RETRY_SECS || now < t);
        read_due && retry_due
    }
}

fn parse(text: &str) -> Value {
    strict::parse(text.as_bytes(), &strict::Limits::with_max_bytes(MAX_LINE).max_depth(16)).unwrap_or(Value::Null)
}

fn change(field: &str, old: Value, new: Value) -> Value {
    let mut m = Map::new();
    m.insert("field".into(), field.into());
    m.insert("old".into(), old);
    m.insert("new".into(), new);
    Value::Object(m)
}

/// The changes from the baseline to `reading` (known values only), and the updated baseline.
pub fn compare(baseline: &mut BTreeMap<String, Known>, reading: &Reading, at: i64) -> (Vec<Value>, Option<i64>) {
    let mut changes = Vec::new();
    let mut previous_at = None;
    for field in FIELDS {
        let Some(new) = reading.values.get(field).filter(|v| !v.is_null()) else { continue };
        let new_text = String::from_utf8(canonical::to_vec(new)).unwrap_or_default();
        if let Some(old) = baseline.get(field)
            && old.value != new_text
        {
            previous_at = Some(previous_at.map_or(old.observed_at, |p: i64| p.max(old.observed_at)));
            let old_v = parse(&old.value);
            if field == "forwards" {
                let olds: Vec<Value> = old_v.as_array().cloned().unwrap_or_default();
                let news: Vec<Value> = new.as_array().cloned().unwrap_or_default();
                for o in olds.iter().filter(|o| !news.contains(o)) {
                    changes.push(change("forward_removed", o.clone(), Value::Null));
                }
                for n in news.iter().filter(|n| !olds.contains(n)) {
                    changes.push(change("forward_added", Value::Null, n.clone()));
                }
            } else {
                changes.push(change(field, old_v, new.clone()));
            }
        }
        baseline.insert(field.to_owned(), Known { value: new_text, observed_at: at });
    }
    (changes, previous_at)
}

fn id(kind: &str, site: &str, at: i64) -> String {
    spud_proto::digest::sha256_hex(format!("{SCHEMA}\0{kind}\0{site}\0{at}").as_bytes()).as_str().to_owned()
}

pub fn settings_record(site: &str, at: i64, reading: &Reading) -> Map {
    let mut m = Map::new();
    m.insert("schema".into(), SCHEMA.into());
    m.insert("kind".into(), "settings".into());
    m.insert("id".into(), id("settings", site, at).into());
    m.insert("site_name".into(), site.into());
    m.insert("observed_at".into(), Value::from(at));
    for (k, v) in &reading.values {
        m.insert((*k).into(), v.clone());
    }
    m.insert("parts".into(), Value::Object(reading.parts.iter().map(|(k, v)| ((*k).to_owned(), Value::from(*v))).collect()));
    m
}

pub fn change_record(site: &str, at: i64, previous_at: Option<i64>, changes: Vec<Value>) -> Map {
    let mut m = Map::new();
    m.insert("schema".into(), SCHEMA.into());
    m.insert("kind".into(), "change".into());
    m.insert("id".into(), id("change", site, at).into());
    m.insert("site_name".into(), site.into());
    m.insert("observed_at".into(), Value::from(at));
    m.insert("previous_observed_at".into(), previous_at.map_or(Value::Null, Value::from));
    m.insert("changes".into(), Value::Array(changes));
    m
}

pub fn line(record: &Map) -> Result<Vec<u8>, &'static str> {
    let mut bytes = canonical::to_vec(&Value::Object(record.clone()));
    if bytes.len() > MAX_LINE {
        return Err("gateway_record_too_large");
    }
    bytes.push(b'\n');
    Ok(bytes)
}

/// What the run reports about the settings read.
#[derive(Clone, Debug, Default, Serialize)]
pub struct GatewayStatus {
    /// Whether a read was due and made this run.
    pub read: bool,
    pub parts: BTreeMap<&'static str, &'static str>,
    pub changes: u64,
    pub last_read: Option<f64>,
    pub reads_total: u64,
    pub failures_total: u64,
    pub last_error: Option<&'static str>,
    /// This read's device-chosen text: characters replaced and texts cut ([`crate::device_text`]).
    pub text_replaced: u64,
    pub text_cut: u64,
}

/// Write a read's records: the settings record, then a change record if anything changed.
/// The baseline is saved only after the lines are synced.
pub fn record_reading(
    cfg: &GatewaySettingsConfig,
    state: &mut SettingsState,
    state_path: &Path,
    reading: &Reading,
    now: f64,
    max_file_bytes: u64,
    keep: usize,
) -> Result<u64, &'static str> {
    let at = now.floor() as i64;
    let mut baseline = state.baseline.clone();
    let (changes, previous_at) = compare(&mut baseline, reading, at);
    let n = changes.len() as u64;
    let mut out = Appender::open(&cfg.output, max_file_bytes, keep)?;
    out.append(&line(&settings_record(&cfg.site_name, at, reading))?)?;
    if !changes.is_empty() {
        out.append(&line(&change_record(&cfg.site_name, at, previous_at, changes))?)?;
    }
    out.sync()?;
    state.baseline = baseline;
    state.last_read = Some(now);
    // Saved across runs and checked for overflow in every build: they saturate (Wave 6V F3).
    state.reads = state.reads.saturating_add(1);
    state.changes_written = state.changes_written.saturating_add(n.min(1));
    state.save(state_path)?;
    Ok(n)
}

/// The settings part of one fetcher run: read when due, write, report. Never stops the run.
pub fn run_part(
    cfg: &GatewaySettingsConfig,
    controller: &ControllerConfig,
    state_dir: &Path,
    now: f64,
    max_file_bytes: u64,
    keep: usize,
) -> GatewayStatus {
    let mut status = GatewayStatus::default();
    let state_path = state_dir.join(STATE_FILE);
    let mut state = match SettingsState::load(&state_path) {
        Ok(s) => s,
        Err(e) => {
            status.last_error = Some(e);
            return status;
        }
    };
    status.last_read = state.last_read;
    status.reads_total = state.reads;
    status.failures_total = state.failures;
    if !state.due(now, cfg.interval_secs) {
        return status;
    }
    status.read = true;
    let reading = match Controller::new(controller) {
        Ok(c) => {
            let get = |list| SettingsPath::new(&cfg.site_name, list).ok_or("config_gateway_site_invalid").and_then(|p| c.get_settings(&p));
            Reading::from_answers(get(SettingsList::PortForwards), get(SettingsList::Settings), get(SettingsList::Networks))
        }
        Err(e) => Reading::from_answers(Err(e), Err(e), Err(e)),
    };
    status.parts = reading.parts.clone();
    (status.text_replaced, status.text_cut) = (reading.text_replaced, reading.text_cut);
    state.last_attempt = Some(now);
    let result = if reading.anything_read() {
        record_reading(cfg, &mut state, &state_path, &reading, now, max_file_bytes, keep)
    } else {
        Err(reading.parts.values().next().copied().unwrap_or("controller_settings_invalid"))
    };
    match result {
        Ok(n) => status.changes = n,
        Err(e) => {
            state.count_failure();
            status.last_error = Some(e);
            let _ = state.save(&state_path);
        }
    }
    status.last_read = state.last_read;
    status.reads_total = state.reads;
    status.failures_total = state.failures;
    status
}

pub const CODES: &[&str] = &[
    "config_gateway_site_invalid",
    "config_gateway_interval_out_of_range",
    "config_gateway_needs_controller",
    "gateway_state_invalid",
    "gateway_state_save_failed",
    "gateway_record_too_large",
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Wave 6V F3: the saved counters saturate; a state file at the limit used to stop every
    /// later read with an overflow panic (overflow checks are on in release builds).
    #[test]
    fn wave6v_saved_counters_saturate() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state_path = dir.path().join(STATE_FILE);
        let cfg: GatewaySettingsConfig =
            serde_json::from_str(&format!(r#"{{"output":"{}/gateway.jsonl"}}"#, dir.path().display())).unwrap();
        cfg.validate().unwrap();
        let mut st = SettingsState::fresh();
        st.reads = u64::MAX;
        st.changes_written = u64::MAX;
        st.failures = u64::MAX;
        st.baseline.insert("upnp".into(), Known { value: "false".into(), observed_at: 1_767_225_000 });
        let settings_ok = spud_proto::strict::parse(
            br#"{"meta":{"rc":"ok"},"data":[{"key":"usg","upnp_enabled":true}]}"#,
            &spud_proto::strict::Limits::with_max_bytes(512),
        )
        .unwrap();
        let reading = Reading::from_answers(
            Err("controller_http_server_error"),
            Ok(settings_ok),
            Err("controller_http_server_error"),
        );
        assert_eq!(record_reading(&cfg, &mut st, &state_path, &reading, 1_767_225_600.0, 1 << 20, 2).unwrap(), 1);
        assert_eq!((st.reads, st.changes_written), (u64::MAX, u64::MAX));
        st.count_failure();
        assert_eq!(st.failures, u64::MAX);
        let reloaded = SettingsState::load(&state_path).unwrap();
        assert_eq!((reloaded.reads, reloaded.changes_written), (u64::MAX, u64::MAX));
    }

    /// Wave 15E: of two WANs with one name, the later must not hide that the first has IPv6 on.
    #[test]
    fn wave15e_two_wans_of_one_name_are_both_kept() {
        let answer = spud_proto::strict::parse(
            br#"{"meta":{"rc":"ok"},"data":[
                {"purpose":"wan","name":"Internet","wan_type_v6":"dhcpv6"},
                {"purpose":"wan","name":"Internet","wan_type_v6":"disabled"},
                {"purpose":"wan","name":"Internet (2)","wan_type_v6":"disabled"}]}"#,
            &spud_proto::strict::Limits::with_max_bytes(1024),
        )
        .unwrap();
        let (on, modes) = wan_ipv6(&answer).unwrap();
        assert_eq!(on, Value::Bool(true));
        assert_eq!(modes.as_object().map(Map::len), Some(3));
    }
}
