//! Six small things an owner asked for, as plain functions over what a form or a bridge gave:
//! away mode and a maintenance window, a routine draft from a case, the sheet for a new sensor,
//! quiet hours, a case as a document, and how far the backups can be trusted.
//!
//! Nothing here writes, sends or runs anything. The forms' values become
//! [`crate::owner_requests::OwnerRequest`]s for the change inbox; the sheet is text; the
//! confidence is a reading of [`crate::bridges::BackupFacts`] that never says more than was
//! measured.

use crate::bridges::{BackupFacts, SensorGateway};
use crate::owner_requests::{MAX_AWAY_HOURS, MAX_MAINTENANCE_MINUTES, OwnerRequest, QuietHours, clock_of, is_machine_name, is_note};
use crate::phone::field;

/// A whole number of at most four digits, without sign or leading zero, within `lo..=hi`.
fn number(text: &str, lo: u32, hi: u32) -> Option<u32> {
    if !crate::changes::is_number_code(text) {
        return None;
    }
    text.parse::<u32>().ok().filter(|n| (lo..=hi).contains(n))
}

/// `on` when the box is ticked, nothing when it is not; anything else is no form of ours.
fn ticked(form: &[(String, String)], key: &str) -> Option<bool> {
    match field(form, key) {
        None => Some(false),
        Some("on") => Some(true),
        Some(_) => None,
    }
}

fn note_of(form: &[(String, String)]) -> Option<String> {
    let note = field(form, "note").unwrap_or("").trim().to_owned();
    is_note(&note).then_some(note)
}

/// Away mode as its form gave it: `state=on` with `hours` and a note, or `state=off`.
pub fn away_from(form: &[(String, String)]) -> Option<OwnerRequest> {
    match field(form, "state")? {
        "off" => Some(OwnerRequest::Away(None)),
        "on" => Some(OwnerRequest::Away(Some((number(field(form, "hours")?, 1, MAX_AWAY_HOURS)?, note_of(form)?)))),
        _ => None,
    }
}

/// A maintenance window as its form gave it: `state=on` with `minutes`, a machine (empty: the
/// whole site) and a note, or `state=off`.
pub fn maintenance_from(form: &[(String, String)]) -> Option<OwnerRequest> {
    match field(form, "state")? {
        "off" => Some(OwnerRequest::Maintenance(None)),
        "on" => {
            let machine = field(form, "machine").unwrap_or("").trim().to_owned();
            if !machine.is_empty() && !is_machine_name(&machine) {
                return None;
            }
            Some(OwnerRequest::Maintenance(Some((number(field(form, "minutes")?, 1, MAX_MAINTENANCE_MINUTES)?, machine, note_of(form)?))))
        }
        _ => None,
    }
}

/// Quiet hours as their form gave them: `state=on` with `start` and `end` (`HH:MM`, UTC) and
/// whether a high alert still wakes the phone, or `state=off`.
pub fn quiet_from(form: &[(String, String)]) -> Option<OwnerRequest> {
    match field(form, "state")? {
        "off" => Some(OwnerRequest::Quiet(None)),
        "on" => {
            let (start, end) = (clock_of(field(form, "start")?)?, clock_of(field(form, "end")?)?);
            let request = OwnerRequest::Quiet(Some(QuietHours { start, end, wake_on_high: ticked(form, "wake_on_high")? }));
            request.is_valid().then_some(request)
        }
        _ => None,
    }
}

/// A routine draft from one case, as its form gave it.
pub fn routine_draft_from(case: &str, form: &[(String, String)]) -> Option<OwnerRequest> {
    let request = OwnerRequest::RoutineDraft { case: case.to_owned(), note: note_of(form)? };
    request.is_valid().then_some(request)
}

// ----------------------------------------------------------------------------- a new sensor

/// The fleet list on the manager.
const FLEET_LIST: &str = "/etc/spudctl/fleet.toml";
/// The sensor's own settings file.
const SENSOR_CONFIG: &str = "/etc/spudguard/agent.toml";
/// The sensor's service.
const SENSOR_UNIT: &str = "spud-agent.service";
/// Stands for the gateway's address until one is known.
pub const GATEWAY_PLACEHOLDER: &str = "<GATEWAY_HOST>:<GATEWAY_PORT>";
/// Stands for the pin of the gateway certificate's key until it is known.
pub const PIN_PLACEHOLDER: &str = "<GATEWAY_KEY_SHA256>";

/// A sensor's processor, as `uname -m` prints it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensorArch {
    /// `x86_64`.
    X86_64,
    /// `aarch64`.
    Aarch64,
}

impl SensorArch {
    /// Both, in the order the page offers them.
    pub const ALL: [SensorArch; 2] = [SensorArch::X86_64, SensorArch::Aarch64];

    /// As `uname -m` prints it.
    pub const fn code(self) -> &'static str {
        match self {
            SensorArch::X86_64 => "x86_64",
            SensorArch::Aarch64 => "aarch64",
        }
    }

    /// As a release names it: the Rust target triple in the tarball's name and in `SHA256SUMS`.
    pub const fn triple(self) -> &'static str {
        match self {
            SensorArch::X86_64 => "x86_64-unknown-linux-gnu",
            SensorArch::Aarch64 => "aarch64-unknown-linux-gnu",
        }
    }

    /// The processor of a code.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.code() == code)
    }
}

/// A sensor's name: one lowercase DNS label, and not one of the two names that are certificates'
/// and no machine's. The same rule as `spudctl`'s own sheet.
pub fn is_sensor_name(text: &str) -> bool {
    is_machine_name(text) && !["gateway", "authority"].contains(&text)
}

/// A gateway host as a command may hold it: an address that is neither unspecified nor
/// multicast, or a full DNS name of lowercase labels whose last is not a number.
fn gateway_host_ok(text: &str) -> bool {
    if let Ok(address) = text.parse::<std::net::IpAddr>() {
        return !address.is_unspecified() && !address.is_multicast();
    }
    let top = text.rsplit('.').next().unwrap_or_default();
    text.len() <= 253 && text.contains('.') && text.split('.').all(is_machine_name) && !top.bytes().all(|b| b.is_ascii_digit())
}

/// The sheet for one new sensor: three steps of commands to read before running them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SensorSheet {
    /// The sensor's name.
    pub hostname: String,
    /// Its processor.
    pub arch: SensorArch,
    /// The gateway's address and port, or [`GATEWAY_PLACEHOLDER`].
    pub gateway: String,
    /// Whether the gateway's address and pin were known, so that nothing is left to fill in.
    pub complete: bool,
    /// The release's file for this sensor, matching the compiled release version and target triple.
    pub asset_name: String,
    /// On the manager: what would be done, then doing it.
    pub step1: Vec<String>,
    /// On the sensor, as root: the pin and the gateway must be the ones on this sheet, then the
    /// service.
    pub step2: Vec<String>,
    /// How to tell that it worked.
    pub step3: Vec<String>,
}

/// Why a sheet was not written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SheetRefusal {
    /// Not `x86_64` or `aarch64`.
    Arch,
    /// Not one lowercase DNS label, or a name that is a certificate's.
    Hostname,
}

impl SheetRefusal {
    /// What to say.
    pub const fn words(self) -> &'static str {
        match self {
            SheetRefusal::Arch => "Choose x86_64 or aarch64.",
            SheetRefusal::Hostname => "A sensor's name is one word of lowercase letters, digits and hyphens, at most 63 characters, and not \u{201c}gateway\u{201d} or \u{201c}authority\u{201d}.",
        }
    }
}

/// Write the sheet. Every value that ends up in a command is made of the few characters its kind
/// allows, so there is nothing to escape and nothing a shell could read as more than a word. A
/// gateway that is not given, or not of its shape, is left as a placeholder. No secret is on the
/// sheet: a sensor makes its own key and never sends it.
pub fn sensor_sheet(arch: &str, hostname: &str, gateway: Option<&SensorGateway>) -> Result<SensorSheet, SheetRefusal> {
    let arch = SensorArch::from_code(arch).ok_or(SheetRefusal::Arch)?;
    if !is_sensor_name(hostname) {
        return Err(SheetRefusal::Hostname);
    }
    let known = gateway.filter(|g| gateway_host_ok(&g.host) && g.port != 0 && crate::validate::is_sha256_hex(&g.key_sha256));
    let (address, gateway_line, pin) = match known {
        Some(g) => match g.host.parse::<std::net::IpAddr>() {
            Ok(ip) => {
                let address = std::net::SocketAddr::new(ip, g.port).to_string();
                (address.clone(), format!("address = \"{address}\""), g.key_sha256.clone())
            }
            Err(_) => (format!("{}:{}", g.host, g.port), format!("server_name = \"{}\"", g.host), g.key_sha256.clone()),
        },
        None => (GATEWAY_PLACEHOLDER.to_owned(), "server_name = \"<GATEWAY_HOST>\"".to_owned(), PIN_PLACEHOLDER.to_owned()),
    };
    let fleet = format!("spudctl fleet add --list {FLEET_LIST} --machine {hostname}");
    Ok(SensorSheet {
        hostname: hostname.to_owned(),
        arch,
        complete: known.is_some(),
        asset_name: format!("spudguard-v{}-{}.tar.gz", env!("CARGO_PKG_VERSION"), arch.triple()),
        step1: vec![fleet.clone(), format!("{fleet} --apply")],
        step2: vec![
            format!(
                "grep -Fx -- 'manager_spki_pin = \"{pin}\"' {SENSOR_CONFIG} && grep -Fx -- '{gateway_line}' {SENSOR_CONFIG} && systemctl enable {SENSOR_UNIT} && systemctl restart {SENSOR_UNIT}"
            ),
            format!("systemctl is-active {SENSOR_UNIT}"),
        ],
        step3: vec![format!("spudctl fleet status --list {FLEET_LIST} --machine {hostname}")],
        gateway: address,
    })
}

// -------------------------------------------------------------------------------- the backups

/// How far the backups can be trusted, from what was measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    /// Recent, checked, restored once and kept where the machines cannot change them.
    High,
    /// Recent and checked, with something not shown.
    Moderate,
    /// Something is known to be wrong or too old.
    Degraded,
    /// Not enough is known to say.
    Unknown,
}

impl Confidence {
    /// The word.
    pub const fn words(self) -> &'static str {
        match self {
            Confidence::High => "High",
            Confidence::Moderate => "Moderate",
            Confidence::Degraded => "Degraded",
            Confidence::Unknown => "Unknown",
        }
    }
}

/// A newest backup older than this is too old.
pub const BACKUP_TOO_OLD_SECS: u64 = 48 * 3600;
/// A newest backup must be younger than this for high confidence.
pub const BACKUP_FRESH_SECS: u64 = 26 * 3600;
/// A check older than this no longer counts.
pub const VERIFY_TOO_OLD_SECS: u64 = 30 * 86_400;
/// A check must be younger than this for high confidence.
pub const VERIFY_FRESH_SECS: u64 = 7 * 86_400;
/// A restore test must be younger than this for high confidence.
pub const RESTORE_FRESH_SECS: u64 = 90 * 86_400;

/// The confidence and the reasons for it, each a fixed sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupConfidence {
    /// The level.
    pub level: Confidence,
    /// Why it is not higher, or for [`Confidence::High`] what was shown.
    pub reasons: Vec<&'static str>,
}

/// Read the confidence off the facts. A fact that was not measured never counts for the
/// backups: what is not known keeps the level at [`Confidence::Unknown`] or below
/// [`Confidence::High`], never above what was shown. Nor does it count against what was
/// measured: a check that failed, or the last one being too old, is [`Confidence::Degraded`]
/// whatever else is not known, and "unknown" never stands in for it.
pub fn backup_confidence(facts: Option<&BackupFacts>) -> BackupConfidence {
    let unknown = |why| BackupConfidence { level: Confidence::Unknown, reasons: vec![why] };
    let Some(f) = facts else { return unknown("Nothing about the backups is reported to this console.") };
    // What is known to be wrong is said first, before anything that is merely not known.
    let mut wrong = Vec::new();
    if f.newest_backup_age_secs.is_some_and(|age| age > BACKUP_TOO_OLD_SECS) {
        wrong.push("The newest backup is more than two days old.");
    }
    match f.last_verify {
        Some((_, false)) => wrong.push("The last check found a backup that did not hold."),
        Some((checked, true)) if checked > VERIFY_TOO_OLD_SECS => wrong.push("The backups were not checked for more than 30 days."),
        _ => {}
    }
    if !wrong.is_empty() {
        return BackupConfidence { level: Confidence::Degraded, reasons: wrong };
    }
    let Some(age) = f.newest_backup_age_secs else { return unknown("When the newest backup finished is not known.") };
    let Some((checked, true)) = f.last_verify else { return unknown("Whether the backups hold was never checked, or is not reported.") };
    let mut missing = Vec::new();
    if age > BACKUP_FRESH_SECS {
        missing.push("The newest backup is more than 26 hours old.");
    }
    if checked > VERIFY_FRESH_SECS {
        missing.push("The backups were not checked in the last 7 days.");
    }
    match f.restore_tested_age_secs {
        Some(tested) if tested <= RESTORE_FRESH_SECS => {}
        Some(_) => missing.push("No restore was tried in the last 90 days."),
        None => missing.push("Whether a restore was ever tried is not known."),
    }
    match f.independent_copy {
        Some(true) => {}
        Some(false) => missing.push("No copy is kept where the machines that are backed up cannot change it."),
        None => missing.push("Whether a copy is kept out of the machines' reach is not known."),
    }
    if missing.is_empty() {
        let shown = vec!["Backed up within 26 hours, checked in the last 7 days, restored in the last 90, and a copy is out of the machines' reach."];
        return BackupConfidence { level: Confidence::High, reasons: shown };
    }
    BackupConfidence { level: Confidence::Moderate, reasons: missing }
}

/// An age in words: "6 hours", "2 days".
pub fn age_words(seconds: u64) -> String {
    let (n, one, many) = match seconds {
        s if s < 3600 => ((s / 60).max(1), "minute", "minutes"),
        s if s < 2 * 86_400 => (s / 3600, "hour", "hours"),
        s => (s / 86_400, "day", "days"),
    };
    format!("{n} {}", if n == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    #[test]
    fn forms_become_requests_only_when_every_value_is_of_its_shape() {
        assert_eq!(away_from(&form(&[("state", "on"), ("hours", "48"), ("note", " At the coast ")])), Some(OwnerRequest::Away(Some((48, "At the coast".into())))));
        assert_eq!(away_from(&form(&[("state", "off")])), Some(OwnerRequest::Away(None)));
        for bad in [vec![("state", "on")], vec![("state", "on"), ("hours", "0")], vec![("state", "on"), ("hours", "337")], vec![("state", "on"), ("hours", "048")], vec![("state", "maybe")], vec![("state", "on"), ("hours", "2"), ("note", "a\u{202e}b")]] {
            assert_eq!(away_from(&form(&bad)), None, "{bad:?}");
        }
        assert_eq!(
            maintenance_from(&form(&[("state", "on"), ("minutes", "90"), ("machine", "nas-1"), ("note", "Disk swap")])),
            Some(OwnerRequest::Maintenance(Some((90, "nas-1".into(), "Disk swap".into()))))
        );
        assert_eq!(maintenance_from(&form(&[("state", "on"), ("minutes", "30")])), Some(OwnerRequest::Maintenance(Some((30, String::new(), String::new())))));
        for bad in [vec![("state", "on"), ("minutes", "481")], vec![("state", "on"), ("minutes", "30"), ("machine", "nas 1")], vec![("state", "on"), ("minutes", "30"), ("machine", "$(reboot)")]] {
            assert_eq!(maintenance_from(&form(&bad)), None, "{bad:?}");
        }
        let quiet = quiet_from(&form(&[("state", "on"), ("start", "22:00"), ("end", "07:00"), ("wake_on_high", "on")]));
        assert_eq!(quiet, Some(OwnerRequest::Quiet(Some(QuietHours { start: 1320, end: 420, wake_on_high: true }))));
        assert_eq!(quiet_from(&form(&[("state", "on"), ("start", "22:00"), ("end", "07:00")])).and_then(|q| q.code()).as_deref(), Some("{\"end\":\"07:00\",\"on\":true,\"start\":\"22:00\",\"wake_on_high\":false}"));
        for bad in [vec![("state", "on"), ("start", "22:00"), ("end", "22:00")], vec![("state", "on"), ("start", "25:00"), ("end", "07:00")], vec![("state", "on"), ("start", "22:00"), ("end", "07:00"), ("wake_on_high", "yes")]] {
            assert_eq!(quiet_from(&form(&bad)), None, "{bad:?}");
        }
        let case = "evt-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(routine_draft_from(case, &form(&[("note", "The nightly backup")])).is_some());
        assert!(routine_draft_from("evt-short", &form(&[])).is_none());
    }

    #[test]
    fn a_sensor_sheet_holds_only_plain_words_and_no_secret() {
        let gateway = SensorGateway { host: "gateway.example.test".into(), port: 8443, key_sha256: "ab".repeat(32) };
        let sheet = sensor_sheet("aarch64", "kitchen-pi", Some(&gateway)).unwrap();
        assert!(sheet.complete);
        assert_eq!(sheet.gateway, "gateway.example.test:8443");
        assert_eq!(sheet.asset_name, format!("spudguard-v{}-aarch64-unknown-linux-gnu.tar.gz", env!("CARGO_PKG_VERSION")));
        assert_eq!(sensor_sheet("x86_64", "kitchen-pi", Some(&gateway)).unwrap().asset_name, format!("spudguard-v{}-x86_64-unknown-linux-gnu.tar.gz", env!("CARGO_PKG_VERSION")));
        assert_eq!(sheet.step1, ["spudctl fleet add --list /etc/spudctl/fleet.toml --machine kitchen-pi", "spudctl fleet add --list /etc/spudctl/fleet.toml --machine kitchen-pi --apply"]);
        assert!(sheet.step2[0].contains(&format!("manager_spki_pin = \"{}\"", "ab".repeat(32))) && sheet.step2[0].contains("server_name = \"gateway.example.test\""));
        assert!(sheet.step2[0].contains("systemctl enable spud-agent.service") && sheet.step2[1] == "systemctl is-active spud-agent.service");
        // An address is written with its port.
        let by_address = SensorGateway { host: "192.0.2.10".into(), ..gateway.clone() };
        assert!(sensor_sheet("x86_64", "host1", Some(&by_address)).unwrap().step2[0].contains("address = \"192.0.2.10:8443\""));
        // Nothing known, or something that is no host, pin or port: placeholders, never the value.
        for unknown in [None, Some(SensorGateway { host: "gw; rm -rf /".into(), ..gateway.clone() }), Some(SensorGateway { key_sha256: "'$(id)'".into(), ..gateway.clone() }), Some(SensorGateway { port: 0, ..gateway.clone() })] {
            let sheet = sensor_sheet("x86_64", "host1", unknown.as_ref()).unwrap();
            assert!(!sheet.complete && sheet.gateway == GATEWAY_PLACEHOLDER && sheet.step2[0].contains(PIN_PLACEHOLDER), "{unknown:?}");
            assert!(!sheet.step2[0].contains("rm -rf") && !sheet.step2[0].contains("$(id)"));
        }
        // What could be more than a name is refused, whatever it is.
        for bad in ["", "Host1", "host 1", "host1;id", "$(id)", "`id`", "host1|id", "a&b", "-host", "host-", "host.example", "gateway", "authority", "h\u{e9}te", &"a".repeat(64), "host1\n", "../etc"] {
            assert_eq!(sensor_sheet("x86_64", bad, Some(&gateway)).unwrap_err(), SheetRefusal::Hostname, "{bad:?}");
        }
        assert!(sensor_sheet("x86_64", &"a".repeat(63), None).is_ok());
        for bad in ["", "arm", "X86_64", "x86_64 ", "amd64"] {
            assert_eq!(sensor_sheet(bad, "host1", None).unwrap_err(), SheetRefusal::Arch, "{bad:?}");
        }
    }

    #[test]
    fn confidence_never_says_more_than_was_measured() {
        let level = |f: Option<BackupFacts>| backup_confidence(f.as_ref()).level;
        let all = BackupFacts { newest_backup_age_secs: Some(3600), last_verify: Some((86_400, true)), restore_tested_age_secs: Some(10 * 86_400), independent_copy: Some(true) };
        assert_eq!(level(Some(all)), Confidence::High);
        assert_eq!(level(None), Confidence::Unknown);
        assert_eq!(level(Some(BackupFacts::default())), Confidence::Unknown);
        // Each fact taken away: never High.
        for less in [
            BackupFacts { newest_backup_age_secs: None, ..all },
            BackupFacts { last_verify: None, ..all },
            BackupFacts { restore_tested_age_secs: None, ..all },
            BackupFacts { independent_copy: None, ..all },
        ] {
            assert_ne!(level(Some(less)), Confidence::High, "{less:?}");
        }
        assert_eq!(level(Some(BackupFacts { newest_backup_age_secs: None, ..all })), Confidence::Unknown);
        assert_eq!(level(Some(BackupFacts { last_verify: None, ..all })), Confidence::Unknown);
        assert_eq!(level(Some(BackupFacts { restore_tested_age_secs: None, ..all })), Confidence::Moderate);
        assert_eq!(level(Some(BackupFacts { independent_copy: Some(false), ..all })), Confidence::Moderate);
        assert_eq!(level(Some(BackupFacts { newest_backup_age_secs: Some(30 * 3600), ..all })), Confidence::Moderate);
        // 28E-L7: the words name the threshold the level uses, 26 hours, not "the last day".
        let at = |secs| backup_confidence(Some(&BackupFacts { newest_backup_age_secs: Some(secs), ..all }));
        assert_eq!(at(BACKUP_FRESH_SECS).level, Confidence::High);
        assert!(at(BACKUP_FRESH_SECS).reasons[0].starts_with("Backed up within 26 hours,"));
        assert_eq!(at(BACKUP_FRESH_SECS + 1).reasons, vec!["The newest backup is more than 26 hours old."]);
        // What is known to be wrong.
        assert_eq!(level(Some(BackupFacts { last_verify: Some((60, false)), ..all })), Confidence::Degraded);
        assert_eq!(level(Some(BackupFacts { newest_backup_age_secs: Some(3 * 86_400), ..all })), Confidence::Degraded);
        assert_eq!(level(Some(BackupFacts { last_verify: Some((31 * 86_400, true)), ..all })), Confidence::Degraded);
        // What is known to be wrong is not hidden by what is not known: a check that failed, or
        // one too old to count, with no word of when the newest backup finished.
        let failed = backup_confidence(Some(&BackupFacts { newest_backup_age_secs: None, last_verify: Some((60, false)), ..all }));
        assert_eq!((failed.level, failed.reasons), (Confidence::Degraded, vec!["The last check found a backup that did not hold."]));
        assert_eq!(level(Some(BackupFacts { newest_backup_age_secs: None, last_verify: Some((60, false)), restore_tested_age_secs: None, independent_copy: None })), Confidence::Degraded);
        assert_eq!(level(Some(BackupFacts { newest_backup_age_secs: None, last_verify: Some((31 * 86_400, true)), ..all })), Confidence::Degraded);
        // And what is not known is still never rounded up: no age, with a check that held, is unknown.
        for held in [Some((60, true)), Some((VERIFY_TOO_OLD_SECS, true)), None] {
            let found = backup_confidence(Some(&BackupFacts { newest_backup_age_secs: None, last_verify: held, ..all }));
            assert_eq!((found.level, found.reasons), (Confidence::Unknown, vec!["When the newest backup finished is not known."]), "{held:?}");
        }
        assert_eq!((age_words(59), age_words(3600), age_words(6 * 3600), age_words(3 * 86_400)), ("1 minute".into(), "1 hour".into(), "6 hours".into(), "3 days".into()));
    }
}
