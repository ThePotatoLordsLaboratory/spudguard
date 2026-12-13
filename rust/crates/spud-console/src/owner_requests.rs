//! The six owner requests that are more than a number or a switch, as the change inbox
//! ([`crate::changes`]) carries them: a custom playbook pack, what line 3 asks, away mode, a
//! maintenance window, a routine draft and quiet hours.
//!
//! Each is one small JSON object in canonical form, at most [`MAX_VALUE_BYTES`], made of a fixed
//! set of members whose shapes are checked here and nowhere else. A value that does not read back
//! as exactly itself is not one. Nothing here is a secret: a pack and a line 3 secret are named by
//! their SHA-256, never given, and a note is plain text without controls. A request for an
//! external agent says `"execution_authority":"none"` in itself ([`EXECUTION_AUTHORITY`]), and
//! one that does not say exactly that does not read.
//!
//! The console only asks. Every one of these needs an admin unlock, which its request carries,
//! and the manager decides. A manager that does not know a request refuses it and says so.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use spud_proto::strict::Limits;
use spud_proto::{Map, Value};
use spud_store::fs::{ModeRule, ensure_private_dir, read_private_file_bounded, write_private_file_atomic};
use zeroize::Zeroizing;

use crate::changes::{AWAY_MODE, LINE3_AGENT, MAINTENANCE, NOT_SET, PLAYBOOK_PACK, QUIET_HOURS, ROUTINE_DRAFT};
use crate::error::{ConsoleError, Result};

/// Longest value, in bytes.
pub const MAX_VALUE_BYTES: usize = 640;
/// Longest note, in characters.
pub const MAX_NOTE_CHARS: usize = 120;
/// Longest away mode, in hours (two weeks).
pub const MAX_AWAY_HOURS: u32 = 336;
/// Longest maintenance window, in minutes (eight hours).
pub const MAX_MAINTENANCE_MINUTES: u32 = 480;
/// Most calls an hour an external agent on line 3 may be given (Wave 34B: 600, was 60; the
/// manager's own bound is `spud_ai::escalation::MAX_ESCALATIONS_PER_HOUR`, raised to match).
pub const MAX_AGENT_PER_HOUR: u32 = 600;
/// Longest webhook address.
pub const MAX_URL_CHARS: usize = 200;
/// The authority an external agent is asked under, said in every request that names one: none.
/// It reads what it is sent and answers. There is no other value.
pub const EXECUTION_AUTHORITY: &str = "none";

/// Who line 3 asks through an external connector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Connector {
    /// The FXBot connector.
    FxBot,
    /// The OpenClaw connector.
    OpenClaw,
    /// Any HTTPS webhook.
    Webhook,
}

impl Connector {
    /// Every connector, in the order the page offers them.
    pub const ALL: [Connector; 3] = [Connector::FxBot, Connector::OpenClaw, Connector::Webhook];

    /// Its code.
    pub const fn code(self) -> &'static str {
        match self {
            Connector::FxBot => "fxbot",
            Connector::OpenClaw => "openclaw",
            Connector::Webhook => "webhook",
        }
    }

    /// Its name on the page.
    pub const fn words(self) -> &'static str {
        match self {
            Connector::FxBot => "FXBot",
            Connector::OpenClaw => "OpenClaw",
            Connector::Webhook => "HTTPS webhook",
        }
    }

    /// The connector of a code.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.code() == code)
    }
}

/// How a request to an external agent is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentAuth {
    /// A bearer token in the `Authorization` header.
    Bearer,
    /// An HMAC-SHA-256 of the body.
    Hmac,
}

impl AgentAuth {
    /// Its code.
    pub const fn code(self) -> &'static str {
        match self {
            AgentAuth::Bearer => "bearer",
            AgentAuth::Hmac => "hmac",
        }
    }

    /// The scheme of a code.
    pub fn from_code(code: &str) -> Option<Self> {
        [AgentAuth::Bearer, AgentAuth::Hmac].into_iter().find(|a| a.code() == code)
    }
}

/// An external agent line 3 asks for advice. It reads what it is sent and answers; it never acts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalAgent {
    /// Which connector.
    pub connector: Connector,
    /// Where it is asked: an `https://` address without credentials, query or fragment.
    pub url: String,
    /// How a request is signed.
    pub auth: AgentAuth,
    /// The SHA-256 of the secret kept in its own file, never the secret.
    pub secret_sha256: Option<String>,
    /// Calls an hour, 1 to [`MAX_AGENT_PER_HOUR`].
    pub per_hour: u32,
}

/// What line 3 asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line3Target {
    /// A second model of another family (the site's own setting).
    SecondModel,
    /// An external agent, for advice only.
    External(ExternalAgent),
}

/// Quiet hours: when the phone is not woken for less than a high alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuietHours {
    /// From, minutes after midnight UTC.
    pub start: u16,
    /// Until, minutes after midnight UTC. Before `start`: until that time the next day.
    pub end: u16,
    /// Whether a high alert still wakes the phone. Critical and sensor-blinded alerts always do.
    pub wake_on_high: bool,
}

/// One request's value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerRequest {
    /// A custom playbook pack by its digest and name, or `None`: the compiled playbooks alone.
    PlaybookPack(Option<(String, String)>),
    /// What line 3 asks.
    Line3(Line3Target),
    /// Away for so many hours, with a note; `None`: back.
    Away(Option<(u32, String)>),
    /// Maintenance for so many minutes on one machine (empty: the whole site), with a note;
    /// `None`: over.
    Maintenance(Option<(u32, String, String)>),
    /// A draft of a routine from one case, with a note. A draft changes nothing by itself.
    RoutineDraft {
        /// The case it was drafted from.
        case: String,
        /// What the owner says is routine about it.
        note: String,
    },
    /// Quiet hours, or `None`: off.
    Quiet(Option<QuietHours>),
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Map>())
}

/// Plain text for a note: no control and no character that hides or reorders text, trimmed, at
/// most [`MAX_NOTE_CHARS`]. Empty is a note too.
pub fn is_note(text: &str) -> bool {
    text.chars().count() <= MAX_NOTE_CHARS
        && text.trim() == text
        && !text.chars().any(|c| c.is_control() || crate::views::is_hidden_char(c))
}

/// One lowercase DNS label, as a machine is named: 1 to 63 of `a-z`, `0-9` and `-`, neither end
/// a hyphen.
pub fn is_machine_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    let end = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    bytes.len() <= 63 && end(bytes.first()) && end(bytes.last()) && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// A pack's name: 1 to 64 of letters, digits, space, `.`, `_` and `-`, neither end a space.
pub fn is_pack_name(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text.trim() == text
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-'))
}

/// An address an external agent is asked at: `https://`, a host, an optional port and path, no
/// credentials, no query, no fragment, no space, at most [`MAX_URL_CHARS`].
///
/// The host is a DNS name ([`crate::validate::is_dns_name`]) or an IPv4 address written as four
/// decimal numbers. An address that is no machine's own is refused: unspecified (`0.0.0.0`),
/// link-local (`169.254.0.0/16`, where a cloud's metadata service answers), multicast and
/// broadcast. So is every other spelling of a number for a host (`999.999.999.999`,
/// `2852039166`, `0xa9fea9fe`), which a reader of addresses may take for one of those. A port
/// has no leading zero.
///
/// Plain `http://` is taken for one host only: the loopback address written exactly `127.0.0.1`,
/// with a port, as an SSH tunnel to a self-hosted agent gives it
/// (`http://127.0.0.1:18787/api/plugins/spudguard-line3/escalate`). The manager's escalation
/// takes plain HTTP to this machine only (`spud_ai::escalation::validate_escalation_url`); this is
/// narrower still: not `localhost`, no other loopback address, no address of the network, no name.
pub fn is_agent_url(text: &str) -> bool {
    let (rest, plain) = match (text.strip_prefix("https://"), text.strip_prefix("http://")) {
        (Some(rest), _) => (rest, false),
        (None, Some(rest)) => (rest, true),
        (None, None) => return false,
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    let host_ok = if plain {
        host == "127.0.0.1" && port.is_some()
    } else {
        match host.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_link_local() && !ip.is_broadcast(),
            Err(_) => crate::validate::is_dns_name(host),
        }
    };
    text.len() <= MAX_URL_CHARS
        && host_ok
        && port.is_none_or(crate::validate::is_url_port)
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~'))
}

/// How an address of a loopback SSH tunnel starts ([`is_agent_url`]'s one plain-HTTP form).
const LOOPBACK_HTTP: &str = "http://127.0.0.1:";

/// An agent's address as a form field gives it: a loopback tunnel's may be typed as the page draws
/// it, without its scheme (`127.0.0.1:<port><path>`), and is then taken as
/// `http://127.0.0.1:<port><path>`; anything else is taken as typed. Either way it is checked
/// afterwards by [`is_agent_url`].
pub fn agent_url_from_form(text: &str) -> String {
    match text.strip_prefix("127.0.0.1:") {
        Some(rest) => format!("{LOOPBACK_HTTP}{rest}"),
        None => text.to_owned(),
    }
}

/// An agent's address as a form field draws it: a loopback tunnel's without its scheme
/// (`127.0.0.1:<port><path>`, which [`agent_url_from_form`] takes back), so that no page carries a
/// plain `http` address; any other as it is.
pub fn agent_url_field(url: &str) -> &str {
    if url.starts_with(LOOPBACK_HTTP) { url.get("http://".len()..).unwrap_or(url) } else { url }
}

/// An agent's address as a page says it: a loopback tunnel's as
/// `127.0.0.1:<port><path> (loopback HTTP tunnel)`; any other as it is.
pub fn display_agent_url(url: &str) -> String {
    if url.starts_with(LOOPBACK_HTTP) { format!("{} (loopback HTTP tunnel)", agent_url_field(url)) } else { url.to_owned() }
}

/// `HH:MM` of minutes after midnight.
pub fn clock_words(minutes: u16) -> String {
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

/// Minutes after midnight of `HH:MM`, exactly five characters.
pub fn clock_of(text: &str) -> Option<u16> {
    let (h, m) = text.split_once(':')?;
    if h.len() != 2 || m.len() != 2 || !text.bytes().all(|b| b.is_ascii_digit() || b == b':') {
        return None;
    }
    let (h, m) = (h.parse::<u16>().ok()?, m.parse::<u16>().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

impl OwnerRequest {
    /// The setting this value is of.
    pub const fn setting(&self) -> &'static str {
        match self {
            OwnerRequest::PlaybookPack(_) => PLAYBOOK_PACK,
            OwnerRequest::Line3(_) => LINE3_AGENT,
            OwnerRequest::Away(_) => AWAY_MODE,
            OwnerRequest::Maintenance(_) => MAINTENANCE,
            OwnerRequest::RoutineDraft { .. } => ROUTINE_DRAFT,
            OwnerRequest::Quiet(_) => QUIET_HOURS,
        }
    }

    fn value(&self) -> Value {
        match self {
            OwnerRequest::PlaybookPack(None) => obj(vec![("enabled", Value::from(false))]),
            OwnerRequest::PlaybookPack(Some((sha, name))) => {
                obj(vec![("enabled", Value::from(true)), ("pack_name", Value::from(name.as_str())), ("sha256", Value::from(sha.as_str()))])
            }
            OwnerRequest::Line3(Line3Target::SecondModel) => obj(vec![("kind", Value::from("second_model"))]),
            OwnerRequest::Line3(Line3Target::External(a)) => {
                let mut pairs = vec![
                    ("auth", Value::from(a.auth.code())),
                    ("connector", Value::from(a.connector.code())),
                    // In the request itself, so that whoever reads the inbox need not know this
                    // console to know it: the agent is asked for advice and given no way to act.
                    ("execution_authority", Value::from(EXECUTION_AUTHORITY)),
                    ("kind", Value::from("external_agent")),
                    ("per_hour", Value::from(i64::from(a.per_hour))),
                    ("url", Value::from(a.url.as_str())),
                ];
                if let Some(sha) = &a.secret_sha256 {
                    pairs.push(("secret_sha256", Value::from(sha.as_str())));
                }
                obj(pairs)
            }
            OwnerRequest::Away(None) | OwnerRequest::Maintenance(None) | OwnerRequest::Quiet(None) => obj(vec![("on", Value::from(false))]),
            OwnerRequest::Away(Some((hours, note))) => {
                obj(vec![("hours", Value::from(i64::from(*hours))), ("note", Value::from(note.as_str())), ("on", Value::from(true))])
            }
            OwnerRequest::Maintenance(Some((minutes, machine, note))) => obj(vec![
                ("machine", Value::from(machine.as_str())),
                ("minutes", Value::from(i64::from(*minutes))),
                ("note", Value::from(note.as_str())),
                ("on", Value::from(true)),
            ]),
            OwnerRequest::RoutineDraft { case, note } => {
                obj(vec![("case", Value::from(case.as_str())), ("note", Value::from(note.as_str())), ("state", Value::from("draft"))])
            }
            OwnerRequest::Quiet(Some(q)) => obj(vec![
                ("end", Value::from(clock_words(q.end))),
                ("on", Value::from(true)),
                ("start", Value::from(clock_words(q.start))),
                ("wake_on_high", Value::from(q.wake_on_high)),
            ]),
        }
    }

    /// Whether every member is of its shape and within its range.
    pub fn is_valid(&self) -> bool {
        match self {
            OwnerRequest::PlaybookPack(None) | OwnerRequest::Away(None) | OwnerRequest::Maintenance(None) | OwnerRequest::Quiet(None) => true,
            OwnerRequest::PlaybookPack(Some((sha, name))) => crate::validate::is_sha256_hex(sha) && is_pack_name(name),
            OwnerRequest::Line3(Line3Target::SecondModel) => true,
            OwnerRequest::Line3(Line3Target::External(a)) => {
                is_agent_url(&a.url)
                    && (1..=MAX_AGENT_PER_HOUR).contains(&a.per_hour)
                    && a.secret_sha256.as_deref().is_none_or(crate::validate::is_sha256_hex)
            }
            OwnerRequest::Away(Some((hours, note))) => (1..=MAX_AWAY_HOURS).contains(hours) && is_note(note),
            OwnerRequest::Maintenance(Some((minutes, machine, note))) => {
                (1..=MAX_MAINTENANCE_MINUTES).contains(minutes) && (machine.is_empty() || is_machine_name(machine)) && is_note(note)
            }
            OwnerRequest::RoutineDraft { case, note } => crate::answers::is_case_id(case) && is_note(note),
            OwnerRequest::Quiet(Some(q)) => q.start < 1440 && q.end < 1440 && q.start != q.end,
        }
    }

    /// The value as the inbox carries it, or `None` for one that is not valid or too long.
    pub fn code(&self) -> Option<String> {
        let text = spud_proto::canonical::to_string(&self.value());
        (self.is_valid() && text.len() <= MAX_VALUE_BYTES).then_some(text)
    }

    /// The value a code of `setting` holds. Only a code that is exactly what [`Self::code`] writes
    /// for it is read: no other member, order or spelling.
    pub fn parse(setting: &str, code: &str) -> Option<Self> {
        if code.len() > MAX_VALUE_BYTES {
            return None;
        }
        let parsed = spud_proto::strict::parse(code.as_bytes(), &Limits::with_max_bytes(MAX_VALUE_BYTES)).ok()?;
        let o = parsed.as_object()?;
        let text = |k: &str| o.get(k).and_then(Value::as_str).map(str::to_owned);
        let number = |k: &str| o.get(k).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
        let flag = |k: &str| o.get(k).and_then(Value::as_bool);
        let read = match setting {
            PLAYBOOK_PACK => match flag("enabled")? {
                false => OwnerRequest::PlaybookPack(None),
                true => OwnerRequest::PlaybookPack(Some((text("sha256")?, text("pack_name")?))),
            },
            LINE3_AGENT => match text("kind")?.as_str() {
                "second_model" => OwnerRequest::Line3(Line3Target::SecondModel),
                "external_agent" => {
                    // Without the word, or with any other, it is no request for an agent.
                    if text("execution_authority")?.as_str() != EXECUTION_AUTHORITY {
                        return None;
                    }
                    OwnerRequest::Line3(Line3Target::External(ExternalAgent {
                        connector: Connector::from_code(&text("connector")?)?,
                        url: text("url")?,
                        auth: AgentAuth::from_code(&text("auth")?)?,
                        secret_sha256: text("secret_sha256"),
                        per_hour: number("per_hour")?,
                    }))
                }
                _ => return None,
            },
            AWAY_MODE => match flag("on")? {
                false => OwnerRequest::Away(None),
                true => OwnerRequest::Away(Some((number("hours")?, text("note")?))),
            },
            MAINTENANCE => match flag("on")? {
                false => OwnerRequest::Maintenance(None),
                true => OwnerRequest::Maintenance(Some((number("minutes")?, text("machine")?, text("note")?))),
            },
            ROUTINE_DRAFT => {
                if text("state")?.as_str() != "draft" {
                    return None;
                }
                OwnerRequest::RoutineDraft { case: text("case")?, note: text("note")? }
            }
            QUIET_HOURS => match flag("on")? {
                false => OwnerRequest::Quiet(None),
                true => OwnerRequest::Quiet(Some(QuietHours {
                    start: clock_of(&text("start")?)?,
                    end: clock_of(&text("end")?)?,
                    wake_on_high: flag("wake_on_high")?,
                })),
            },
            _ => return None,
        };
        (read.code().as_deref() == Some(code)).then_some(read)
    }

    /// The value in words, as a page says it. Never a secret: there is none in it.
    pub fn words(&self) -> String {
        match self {
            OwnerRequest::PlaybookPack(None) => "the built-in playbooks only".to_owned(),
            OwnerRequest::PlaybookPack(Some((sha, name))) => format!("pack \u{201c}{name}\u{201d} (sha256 {})", short(sha)),
            OwnerRequest::Line3(Line3Target::SecondModel) => "a second model of another family".to_owned(),
            OwnerRequest::Line3(Line3Target::External(a)) => {
                format!("{} for advice only, at most {} an hour", a.connector.words(), a.per_hour)
            }
            OwnerRequest::Away(None) => "not away".to_owned(),
            OwnerRequest::Away(Some((hours, _))) => format!("away for {}", plural(*hours, "hour", "hours")),
            OwnerRequest::Maintenance(None) => "no maintenance window".to_owned(),
            OwnerRequest::Maintenance(Some((minutes, machine, _))) => {
                let on = if machine.is_empty() { "the whole site".to_owned() } else { machine.clone() };
                format!("maintenance on {on} for {}", plural(*minutes, "minute", "minutes"))
            }
            OwnerRequest::RoutineDraft { .. } => "a routine draft".to_owned(),
            OwnerRequest::Quiet(None) => "no quiet hours".to_owned(),
            OwnerRequest::Quiet(Some(q)) => format!("quiet from {} to {} UTC", clock_words(q.start), clock_words(q.end)),
        }
    }
}

fn plural(n: u32, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The first twelve characters of a digest, for a line of a page.
pub fn short(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

// ----------------------------------------------------------------- an external agent's secret

/// Longest secret of an external agent, in bytes.
pub const MAX_AGENT_SECRET_BYTES: usize = 512;

/// A secret as it may be kept: 16 to [`MAX_AGENT_SECRET_BYTES`] printable ASCII characters, no
/// space.
pub fn is_agent_secret(secret: &str) -> bool {
    (16..=MAX_AGENT_SECRET_BYTES).contains(&secret.len()) && secret.bytes().all(|b| b.is_ascii_graphic())
}

/// The digest a secret is named by everywhere else.
pub fn agent_secret_sha256(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// Where the secret with this digest is kept. `None` for what is no digest.
pub fn agent_secret_path(dir: &Path, sha256: &str) -> Option<PathBuf> {
    crate::validate::is_sha256_hex(sha256).then(|| dir.join(format!("line3-{sha256}.key")))
}

/// Keep a secret in an owner-only file named by its digest, put in place whole. The digest, and
/// whether there was no file for it before. The secret is written nowhere else.
pub fn keep_agent_secret(dir: &Path, secret: &str) -> Result<(String, bool)> {
    let failed = || ConsoleError::new(503, "agent_secret_not_kept");
    if !is_agent_secret(secret) {
        return Err(ConsoleError::new(400, "invalid_agent_secret"));
    }
    let sha256 = agent_secret_sha256(secret);
    let path = agent_secret_path(dir, &sha256).ok_or_else(failed)?;
    ensure_private_dir(dir).map_err(|_| failed())?;
    let new = std::fs::symlink_metadata(&path).is_err();
    write_private_file_atomic(&path, secret.as_bytes()).map_err(|_| failed())?;
    Ok((sha256, new))
}

/// The kept secret with this digest: the file must be owner-only and hold exactly the bytes it
/// is named by.
pub fn read_agent_secret(dir: &Path, sha256: &str) -> Result<Zeroizing<String>> {
    let unreadable = || ConsoleError::new(503, "agent_secret_unreadable");
    let path = agent_secret_path(dir, sha256).ok_or_else(unreadable)?;
    let bytes = Zeroizing::new(read_private_file_bounded(&path, MAX_AGENT_SECRET_BYTES as u64, ModeRule::ExactlyOwnerRw).map_err(|_| unreadable())?);
    let text = Zeroizing::new(std::str::from_utf8(&bytes).map_err(|_| unreadable())?.to_owned());
    if agent_secret_sha256(&text) != sha256 || !is_agent_secret(&text) {
        return Err(unreadable());
    }
    Ok(text)
}

/// Remove a kept secret nothing asked for after all. Whether there was one.
pub fn drop_agent_secret(dir: &Path, sha256: &str) -> bool {
    agent_secret_path(dir, sha256).is_some_and(|p| std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) && std::fs::remove_file(p).is_ok())
}

/// Whether `code` may be the old value of `setting` in a request: [`NOT_SET`], or a value that
/// reads. A new value is only ever one that reads ([`crate::changes::NewChange::check`]): "not
/// set" says that nothing was asked before, and is never asked for.
pub fn is_code(setting: &str, code: &str) -> bool {
    code == NOT_SET || OwnerRequest::parse(setting, code).is_some()
}

/// A value of one of these settings in words; a code that does not read is not repeated.
pub fn words_of(setting: &str, code: &str) -> String {
    if code == NOT_SET {
        return "not set".to_owned();
    }
    OwnerRequest::parse(setting, code).map_or_else(|| "not known here".to_owned(), |r| r.words())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASE: &str = "evt-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn every() -> Vec<OwnerRequest> {
        vec![
            OwnerRequest::PlaybookPack(None),
            OwnerRequest::PlaybookPack(Some((SHA.into(), "Home lab v2".into()))),
            OwnerRequest::Line3(Line3Target::SecondModel),
            OwnerRequest::Line3(Line3Target::External(ExternalAgent {
                connector: Connector::Webhook,
                url: "https://agent.example.test:8443/hooks/spud".into(),
                auth: AgentAuth::Hmac,
                secret_sha256: Some(SHA.into()),
                per_hour: 12,
            })),
            OwnerRequest::Line3(Line3Target::External(ExternalAgent {
                connector: Connector::FxBot,
                url: "https://fxbot.example.test".into(),
                auth: AgentAuth::Bearer,
                secret_sha256: None,
                per_hour: 60,
            })),
            OwnerRequest::Away(None),
            OwnerRequest::Away(Some((48, "At the coast until Sunday".into()))),
            OwnerRequest::Maintenance(None),
            OwnerRequest::Maintenance(Some((90, "nas-1".into(), "Disk swap".into()))),
            OwnerRequest::Maintenance(Some((30, String::new(), String::new()))),
            OwnerRequest::RoutineDraft { case: CASE.into(), note: "The nightly backup".into() },
            OwnerRequest::Quiet(None),
            OwnerRequest::Quiet(Some(QuietHours { start: 22 * 60, end: 7 * 60, wake_on_high: true })),
        ]
    }

    #[test]
    fn an_agents_secret_is_kept_owner_only_under_its_digest_and_read_back_checked() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let dir = home.path().join("keys");
        let secret = "s3cret-of-twenty-chars";
        let (sha, new) = keep_agent_secret(&dir, secret).unwrap();
        assert!(new && sha == agent_secret_sha256(secret));
        let path = agent_secret_path(&dir, &sha).unwrap();
        assert_eq!(path.file_name().unwrap().to_str().unwrap(), format!("line3-{sha}.key"));
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(read_agent_secret(&dir, &sha).unwrap().as_str(), secret);
        // Kept again it is the same file; another digest, a wider mode or other bytes do not read.
        assert_eq!(keep_agent_secret(&dir, secret).unwrap(), (sha.clone(), false));
        assert_eq!(read_agent_secret(&dir, &"0".repeat(64)).unwrap_err().code(), "agent_secret_unreadable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_agent_secret(&dir, &sha).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&path, "another-secret-of-length").unwrap();
        assert!(read_agent_secret(&dir, &sha).is_err());
        assert!(drop_agent_secret(&dir, &sha) && !drop_agent_secret(&dir, &sha));
        // Too short, with a space, or not ASCII: never kept.
        for bad in ["short", "has a space in the middle", "caf\u{e9}-secret-long-enough"] {
            assert_eq!(keep_agent_secret(&dir, bad).unwrap_err().code(), "invalid_agent_secret", "{bad}");
        }
        assert!(agent_secret_path(&dir, "../x").is_none());
    }

    #[test]
    fn every_value_reads_back_as_itself_and_is_small() {
        assert!(crate::answers::is_case_id(CASE));
        for r in every() {
            let code = r.code().unwrap_or_else(|| panic!("{r:?}"));
            assert!(code.len() <= MAX_VALUE_BYTES);
            assert_eq!(OwnerRequest::parse(r.setting(), &code), Some(r.clone()), "{code}");
            assert!(is_code(r.setting(), &code));
            // Not under another setting, and not with a member more.
            for other in crate::changes::DESK_SETTINGS.into_iter().filter(|s| *s != r.setting()) {
                let same_shape = OwnerRequest::parse(other, &code).is_some_and(|o| o.code().as_deref() == Some(code.as_str()));
                assert!(!same_shape || code == "{\"on\":false}", "{other} {code}");
            }
            assert_eq!(OwnerRequest::parse(r.setting(), &code.replacen('{', "{\"aaa\":1,", 1)), None);
            assert!(!r.words().contains(SHA), "a whole digest is not for a line of a page");
        }
        assert!(is_code(AWAY_MODE, NOT_SET));
        assert_eq!(words_of(AWAY_MODE, "{\"on\":true}"), "not known here");
    }

    #[test]
    fn what_is_out_of_range_or_not_plain_is_refused() {
        let external = |url: &str, per_hour| {
            OwnerRequest::Line3(Line3Target::External(ExternalAgent {
                connector: Connector::OpenClaw,
                url: url.into(),
                auth: AgentAuth::Bearer,
                secret_sha256: None,
                per_hour,
            }))
        };
        for bad in [
            OwnerRequest::PlaybookPack(Some(("abc".into(), "x".into()))),
            OwnerRequest::PlaybookPack(Some((SHA.into(), " x".into()))),
            OwnerRequest::PlaybookPack(Some((SHA.into(), "a<b".into()))),
            OwnerRequest::Away(Some((0, String::new()))),
            OwnerRequest::Away(Some((MAX_AWAY_HOURS + 1, String::new()))),
            OwnerRequest::Away(Some((1, "line\nbreak".into()))),
            OwnerRequest::Away(Some((1, "hidden\u{202e}text".into()))),
            OwnerRequest::Away(Some((1, "x".repeat(MAX_NOTE_CHARS + 1)))),
            OwnerRequest::Maintenance(Some((0, String::new(), String::new()))),
            OwnerRequest::Maintenance(Some((MAX_MAINTENANCE_MINUTES + 1, String::new(), String::new()))),
            OwnerRequest::Maintenance(Some((5, "Nas_1".into(), String::new()))),
            OwnerRequest::Maintenance(Some((5, "nas-1; reboot".into(), String::new()))),
            OwnerRequest::RoutineDraft { case: "nope".into(), note: String::new() },
            OwnerRequest::Quiet(Some(QuietHours { start: 60, end: 60, wake_on_high: true })),
            OwnerRequest::Quiet(Some(QuietHours { start: 1440, end: 60, wake_on_high: true })),
            external("http://agent.example.test", 5),
            external("https://user:pw@agent.example.test", 5),
            external("https://agent.example.test/hook?token=1", 5),
            external("https://agent.example.test/hook#x", 5),
            external("https://agent.example.test/a b", 5),
            external("https://", 5),
            external("https://agent.example.test", 0),
            external("https://agent.example.test", MAX_AGENT_PER_HOUR + 1),
        ] {
            assert!(!bad.is_valid(), "{bad:?}");
            assert_eq!(bad.code(), None, "{bad:?}");
        }
        // Wave 34B: up to 600 calls an hour.
        assert_eq!(MAX_AGENT_PER_HOUR, 600);
        for good in [1, 60, 61, MAX_AGENT_PER_HOUR] {
            let r = external("https://agent.example.test", good);
            assert!(r.is_valid(), "{good}");
            assert!(r.code().is_some(), "{good}");
        }
        assert_eq!(clock_of("07:30"), Some(450));
        for bad in ["7:30", "24:00", "07:60", "07-30", "0730", " 7:30", "07:3o"] {
            assert_eq!(clock_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_agent_is_never_asked_at_an_address_that_is_no_machine_s_own() {
        let asked_at = |url: &str| {
            OwnerRequest::Line3(Line3Target::External(ExternalAgent { connector: Connector::Webhook, url: url.into(), auth: AgentAuth::Bearer, secret_sha256: None, per_hour: 6 }))
        };
        // Link-local (a cloud's metadata service), unspecified, multicast, broadcast, a number
        // that is no address, the same addresses spelled as one number, and a port with a zero
        // before it.
        for refused in [
            "https://169.254.169.254/latest/meta-data",
            "https://169.254.0.1:8443/hook",
            "https://0.0.0.0/hook",
            "https://224.0.0.1/hook",
            "https://239.255.255.250/hook",
            "https://255.255.255.255/hook",
            "https://999.999.999.999/hook",
            "https://256.1.1.1/hook",
            "https://169.254.169.0254/hook",
            "https://169.254.43518/hook",
            "https://2852039166/latest/meta-data",
            "https://0xa9fea9fe/latest/meta-data",
            "https://0XA9FEA9FE/latest/meta-data",
            "https://0x/hook",
            "https://hook.example.0x1f/v1",
            "https://hook.example.7/v1",
            "https://1.2.3.4./hook",
            "https://[fe80::1]/hook",
            "https://hook..example/v1",
            "https://hook.example:0443/v1",
            "https://hook.example:0/v1",
            "https://hook.example:00/v1",
            "https://hook.example:65536/v1",
            "https://hook.example:/v1",
            // Plain HTTP: only to 127.0.0.1, with a port (an SSH tunnel), and nothing else.
            "http://127.0.0.1/escalate",
            "http://127.0.0.1:/escalate",
            "http://127.0.0.1:0/escalate",
            "http://127.0.0.1:018787/escalate",
            "http://127.0.0.2:8787/escalate",
            "http://localhost:8787/escalate",
            // An address of the network (documentation ranges: the public-tree check refuses
            // a private one in any file).
            "http://192.0.2.10:8787/escalate",
            "http://198.51.100.20:8787/escalate",
            "http://169.254.169.254:80/latest",
            "http://example.com/escalate",
            "http://example.com:8787/escalate",
            "http://[::1]:8787/escalate",
            "http://0.0.0.0:8787/escalate",
            "http://127.0.0.1:18787/escalate?x=1",
            "http://127.0.0.1:18787/escalate#x",
            "http://127.0.0.1:18787/esc alate",
            "HTTP://127.0.0.1:18787/escalate",
            "ftp://127.0.0.1:18787/escalate",
        ] {
            assert!(!is_agent_url(refused), "{refused}");
            assert_eq!(asked_at(refused).code(), None, "{refused}");
        }
        // Plain HTTP with user information before the loopback address, or the loopback
        // address as user information before another host: refused. Put together here so that
        // no credential-shaped address is written whole in the tree (the public export's
        // privacy audit; Astra R1 of Wave 33, P1 #3).
        let with_user = ["http", "://", "user", ":", "pass", "@", "127.0.0.1", ":", "18787", "/escalate"].concat();
        let loopback_as_user = ["http", "://", "127.0.0.1", ":", "18787", "@", "evil.example", "/escalate"].concat();
        for refused in [&with_user, &loopback_as_user] {
            assert!(refused.contains('@'), "{refused}");
            assert!(!is_agent_url(refused), "{refused}");
            assert_eq!(asked_at(refused).code(), None, "{refused}");
        }
        // A name, and the address of one machine.
        for taken in [
            "https://hook.example/v1",
            "https://hook.example:443/v1",
            "https://hook.example:65535",
            "https://agent-1.lan.example.test:8443/hooks/spud",
            "https://0x.example/hook",
            "https://7.example/hook",
            "https://192.0.2.10/hook",
            "https://198.51.100.20:8443/hook",
            "http://127.0.0.1:18787/api/plugins/spudguard-line3/escalate",
            "http://127.0.0.1:8787",
        ] {
            assert!(is_agent_url(taken), "{taken}");
            let code = asked_at(taken).code().unwrap_or_else(|| panic!("{taken}"));
            assert_eq!(OwnerRequest::parse(LINE3_AGENT, &code), Some(asked_at(taken)), "{taken}");
        }
    }

    #[test]
    fn a_request_for_an_external_agent_says_that_it_is_given_no_authority() {
        let agent = |secret: Option<&str>| {
            OwnerRequest::Line3(Line3Target::External(ExternalAgent {
                connector: Connector::FxBot,
                url: "https://fxbot.example.test".into(),
                auth: AgentAuth::Bearer,
                secret_sha256: secret.map(str::to_owned),
                per_hour: 60,
            }))
        };
        let code = agent(None).code().unwrap();
        assert_eq!(code, "{\"auth\":\"bearer\",\"connector\":\"fxbot\",\"execution_authority\":\"none\",\"kind\":\"external_agent\",\"per_hour\":60,\"url\":\"https://fxbot.example.test\"}");
        assert!(agent(Some(SHA)).code().unwrap().contains("\"execution_authority\":\"none\""));
        assert_eq!((EXECUTION_AUTHORITY, OwnerRequest::parse(LINE3_AGENT, &code)), ("none", Some(agent(None))));
        // Left out, or any other word or value: it does not read, so it is never asked for and
        // never shown as what was asked.
        let said = "\"execution_authority\":\"none\"";
        assert_eq!(code.matches(said).count(), 1);
        assert_eq!(OwnerRequest::parse(LINE3_AGENT, &code.replace(&format!("{said},"), "")), None);
        for other in ["\"full\"", "\"execute\"", "\"read_only\"", "\"None\"", "\"none \"", "\"\"", "null", "false", "0", "[\"none\"]"] {
            let claimed = code.replace(said, &format!("\"execution_authority\":{other}"));
            assert_ne!(claimed, code);
            assert_eq!(OwnerRequest::parse(LINE3_AGENT, &claimed), None, "{other}");
            assert!(!is_code(LINE3_AGENT, &claimed) && words_of(LINE3_AGENT, &claimed) == "not known here", "{other}");
        }
        // A second model is the site's own setting: there is no agent to say it of.
        let second = OwnerRequest::Line3(Line3Target::SecondModel).code().unwrap();
        assert_eq!(second, "{\"kind\":\"second_model\"}");
        assert_eq!(OwnerRequest::parse(LINE3_AGENT, "{\"execution_authority\":\"none\",\"kind\":\"second_model\"}"), None);
    }
}
