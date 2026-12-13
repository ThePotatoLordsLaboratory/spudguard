//! Notify configuration and credential files.
//!
//! The role config (`/etc/spudguard/notify.toml`, or the `notify.json`
//! registry) is read once with `spud_store::fs::read_trusted_config` (bounded,
//! root- or self-owned, not group/world-writable); record the returned sha256.
//! It holds **paths** to the secrets, never the secrets: the ntfy topic (a
//! bearer secret on public ntfy.sh), an optional access token (self-hosted ntfy
//! with ACLs, OD-7/OD-13) and the optional I-13 ack topic live in owner-only
//! files that are re-read for every request, as in Python, so they can be
//! rotated without a restart.

use crate::error::{NotifyError, Result};
use crate::quiet_hours::QuietHoursConfig;
use serde::Deserialize;
use spud_proto::Rejected;
use spud_store::StoreError;
use spud_store::fs::{ModeRule, read_private_file_bounded, read_trusted_config};
use std::fmt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Config file byte cap.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// Topic file byte cap (Python reads 162 bytes).
pub const MAX_TOPIC_FILE_BYTES: u64 = 162;
/// Token file byte cap.
pub const MAX_TOKEN_FILE_BYTES: u64 = 256;
/// Upper bound on the whole-request timeout: the request must finish well
/// inside the 30 s outbox lease so completion is not refused as stale.
pub const MAX_REQUEST_TIMEOUT_MS: u64 = 20_000;
/// Python's connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 8_000;
/// Python's 8 s connect plus 10 s request timer.
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 18_000;
/// Public ntfy (EX-2).
pub const DEFAULT_SERVER: &str = "https://ntfy.sh";
/// Debian/Ubuntu system CA bundle (configurable).
pub const DEFAULT_CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

fn default_server() -> String {
    DEFAULT_SERVER.to_owned()
}

fn default_ca_bundle() -> PathBuf {
    PathBuf::from(DEFAULT_CA_BUNDLE)
}

fn default_connect() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_MS
}

fn default_request() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_MS
}

/// `notify` role configuration.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyConfig {
    /// ntfy base URL: `https://host[:port]`, no path, query or credentials.
    #[serde(default = "default_server")]
    pub server: String,
    /// Owner-only file holding the publish topic (`[A-Za-z0-9_-]{16,160}`).
    pub topic_file: PathBuf,
    /// Owner-only file holding an ntfy access token (sent as a bearer token).
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Owner-only file holding the I-13 handset ack topic.
    #[serde(default)]
    pub ack_topic_file: Option<PathBuf>,
    /// PEM bundle of trusted roots (system bundle, or a private CA for self-hosted ntfy).
    #[serde(default = "default_ca_bundle")]
    pub ca_bundle: PathBuf,
    /// OD-7: name hosts and detections in the daily brief. Refused for public ntfy.sh.
    #[serde(default)]
    pub brief_host_labels: bool,
    /// TCP+TLS connect timeout.
    #[serde(default = "default_connect")]
    pub connect_timeout_ms: u64,
    /// Whole-request timeout (connect, send, bounded response read).
    #[serde(default = "default_request")]
    pub request_timeout_ms: u64,
    /// A daily window in which routine notifications wait for the brief. Absent: none.
    #[serde(default)]
    pub quiet_hours: Option<QuietHoursConfig>,
}

impl NotifyConfig {
    /// A config with defaults and the given topic file.
    pub fn with_topic_file(topic_file: impl Into<PathBuf>) -> Self {
        NotifyConfig {
            server: default_server(),
            topic_file: topic_file.into(),
            token_file: None,
            ack_topic_file: None,
            ca_bundle: default_ca_bundle(),
            brief_host_labels: false,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
            quiet_hours: None,
        }
    }

    /// Parse TOML bytes (then [`NotifyConfig::validate`]).
    pub fn from_toml(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CONFIG_BYTES as usize {
            return Err(NotifyError::Config("notify_config_format"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| NotifyError::Config("notify_config_format"))?;
        let cfg: NotifyConfig = toml::from_str(text).map_err(|_| NotifyError::Config("notify_config_format"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse strict JSON bytes (duplicate keys and unknown fields refused).
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let limits = spud_proto::strict::Limits::with_max_bytes(MAX_CONFIG_BYTES as usize);
        let cfg: NotifyConfig =
            spud_proto::from_slice(bytes, &limits).map_err(|_| NotifyError::Config("notify_config_format"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Read a trusted config file (`.toml` or `.json`). Returns the config and
    /// the file's sha256 (record it with every case and receipt).
    pub fn load(path: &Path) -> Result<(Self, String)> {
        let (bytes, sha256) = read_trusted_config(path, MAX_CONFIG_BYTES)?;
        let cfg = match path.extension().and_then(|e| e.to_str()) {
            Some("toml") => Self::from_toml(&bytes)?,
            Some("json") => Self::from_json(&bytes)?,
            _ => return Err(NotifyError::Config("notify_config_format")),
        };
        Ok((cfg, sha256))
    }

    /// The validated server URL (always ends in `/`).
    pub fn server_url(&self) -> Result<reqwest::Url> {
        parse_server(&self.server, true)
    }

    /// Check every field.
    pub fn validate(&self) -> Result<()> {
        let url = self.server_url()?;
        for path in
            [Some(&self.topic_file), self.token_file.as_ref(), self.ack_topic_file.as_ref(), Some(&self.ca_bundle)]
                .into_iter()
                .flatten()
        {
            if !path.is_absolute() || path.as_os_str().len() > 4096 {
                return Err(NotifyError::Config("notify_config_path"));
            }
        }
        if self.brief_host_labels && url.host_str().is_some_and(is_public_ntfy_host) {
            // OD-7: public topics are readable by anyone holding the name.
            return Err(NotifyError::Config("brief_labels_require_private_ntfy"));
        }
        if !(1_000..=DEFAULT_CONNECT_TIMEOUT_MS).contains(&self.connect_timeout_ms)
            || !(self.connect_timeout_ms..=MAX_REQUEST_TIMEOUT_MS).contains(&self.request_timeout_ms)
        {
            return Err(NotifyError::Config("notify_config_timeouts"));
        }
        if let Some(quiet_hours) = &self.quiet_hours {
            quiet_hours.validate()?;
        }
        Ok(())
    }
}

/// True when `host` names public ntfy.sh (OD-7: anyone holding a topic name reads it): the
/// name itself in any case, the same name written with one or more trailing dots (the
/// fully-qualified spelling resolves and validates the same certificate), or any name under it.
/// Used to refuse `brief_host_labels` there, so names never go to the public server.
pub fn is_public_ntfy_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.eq_ignore_ascii_case("ntfy.sh")
        || (host.len() > ".ntfy.sh".len()
            && host.get(host.len() - ".ntfy.sh".len()..).is_some_and(|tail| tail.eq_ignore_ascii_case(".ntfy.sh")))
}

/// Validate a base URL. `https_only` is false only for loopback test servers.
pub(crate) fn parse_server(text: &str, https_only: bool) -> Result<reqwest::Url> {
    let bad = || NotifyError::Config("notify_server_url");
    // The URL parser normalizes control characters, backslashes and dot segments.
    // Accept only a literal origin with an optional single trailing slash before parsing.
    if text.len() > 256 || text.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(bad());
    }
    let (_, authority) = text.split_once("://").ok_or_else(bad)?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty() || authority.contains(['/', '\\', '@']) {
        return Err(bad());
    }
    let url = reqwest::Url::parse(text).map_err(|_| bad())?;
    let scheme_ok = url.scheme() == "https" || (!https_only && url.scheme() == "http");
    if !scheme_ok
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(bad());
    }
    Ok(url)
}

fn credential_error(e: &StoreError) -> Rejected {
    Rejected::new(match e {
        StoreError::Missing => "notification_credential_missing",
        StoreError::TooLarge => "notification_credential_format",
        StoreError::Symlink
        | StoreError::NotRegular
        | StoreError::WrongOwner
        | StoreError::BadMode
        | StoreError::HardLinked
        | StoreError::OpenDbInode => "notification_credential_permissions",
        _ => "notification_credential_unreadable",
    })
}

/// Python `str.strip()` on ASCII text (includes `\x1c`-`\x1f`).
fn py_strip(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\u{b}' || ('\u{1c}'..='\u{1f}').contains(&c))
}

fn read_secret(path: &Path, max: u64) -> std::result::Result<Zeroizing<String>, Rejected> {
    let raw =
        Zeroizing::new(read_private_file_bounded(path, max, ModeRule::OwnerOnly).map_err(|e| credential_error(&e))?);
    if !raw.is_ascii() {
        return Err(Rejected::new("notification_credential_format"));
    }
    let text = std::str::from_utf8(&raw).map_err(|_| Rejected::new("notification_credential_format"))?;
    Ok(Zeroizing::new(py_strip(text).to_owned()))
}

fn topic_shape(t: &str) -> bool {
    (16..=160).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A validated ntfy topic (`[A-Za-z0-9_-]{16,160}`). On public ntfy.sh the
/// topic name is the only secret; `Debug` never prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct Topic(Zeroizing<String>);

impl Topic {
    /// Validate a topic string.
    pub fn new(text: &str) -> std::result::Result<Self, Rejected> {
        if topic_shape(text) {
            Ok(Topic(Zeroizing::new(text.to_owned())))
        } else {
            Err(Rejected::new("notification_credential_format"))
        }
    }

    /// The topic (URL-safe by construction).
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Topic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Topic(<redacted>)")
    }
}

/// Python `publish`'s topic read: owner-only regular file, at most 162
/// bytes, ASCII, stripped, `[A-Za-z0-9_-]{16,160}`.
pub fn read_topic(path: &Path) -> std::result::Result<Topic, Rejected> {
    let text = read_secret(path, MAX_TOPIC_FILE_BYTES)?;
    Topic::new(&text)
}

/// An ntfy access token. `Debug` never prints it; memory is zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(Zeroizing<String>);

impl Token {
    /// Validate a token string (`[A-Za-z0-9_-]{8,200}`).
    pub fn new(text: &str) -> std::result::Result<Self, Rejected> {
        let ok = (8..=200).contains(&text.len())
            && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if ok {
            Ok(Token(Zeroizing::new(text.to_owned())))
        } else {
            Err(Rejected::new("notification_credential_format"))
        }
    }

    /// The token.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// Read an owner-only token file.
pub fn read_token(path: &Path) -> std::result::Result<Token, Rejected> {
    let text = read_secret(path, MAX_TOKEN_FILE_BYTES)?;
    Token::new(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn private_dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    fn write(path: &Path, data: &[u8], mode: u32) {
        std::fs::write(path, data).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn topic_file_rules_match_python() {
        let dir = private_dir();
        let p = dir.path().join("topic");
        write(&p, b"  abcdefghijklmnop_-XYZ\n", 0o600);
        assert_eq!(read_topic(&p).unwrap().expose(), "abcdefghijklmnop_-XYZ");
        assert_eq!(format!("{:?}", read_topic(&p).unwrap()), "Topic(<redacted>)");
        write(&p, b"short", 0o600);
        assert_eq!(read_topic(&p).unwrap_err().code(), "notification_credential_format");
        write(&p, b"abcdefghijklmnop/evil", 0o600);
        assert_eq!(read_topic(&p).unwrap_err().code(), "notification_credential_format");
        write(&p, "abcdefghijklmnop\u{e9}".as_bytes(), 0o600);
        assert_eq!(read_topic(&p).unwrap_err().code(), "notification_credential_format");
        write(&p, &[b'a'; 163], 0o600);
        assert_eq!(read_topic(&p).unwrap_err().code(), "notification_credential_format");
        write(&p, b"abcdefghijklmnopqrst", 0o640);
        assert_eq!(read_topic(&p).unwrap_err().code(), "notification_credential_permissions");
        let link = dir.path().join("link");
        write(&p, b"abcdefghijklmnopqrst", 0o600);
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert_eq!(read_topic(&link).unwrap_err().code(), "notification_credential_permissions");
        assert_eq!(read_topic(&dir.path().join("absent")).unwrap_err().code(), "notification_credential_missing");
    }

    #[test]
    fn token_file_rules() {
        let dir = private_dir();
        let p = dir.path().join("token");
        write(&p, b"tk_abcdefghijklmnopqrstuvwxyz012\n", 0o400);
        assert_eq!(read_token(&p).unwrap().expose(), "tk_abcdefghijklmnopqrstuvwxyz012");
        assert_eq!(format!("{:?}", read_token(&p).unwrap()), "Token(<redacted>)");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        write(&p, b"tk bad token", 0o600);
        assert_eq!(read_token(&p).unwrap_err().code(), "notification_credential_format");
    }

    #[test]
    fn config_parsing_is_strict() {
        let cfg = NotifyConfig::from_toml(b"topic_file = \"/var/lib/spudguard/notify/topic\"\n").unwrap();
        assert_eq!(cfg.server, "https://ntfy.sh");
        assert!(!cfg.brief_host_labels);
        assert_eq!(cfg.server_url().unwrap().as_str(), "https://ntfy.sh/");
        assert!(NotifyConfig::from_toml(b"topic_file = \"/t\"\nsurprise = 1\n").is_err());
        assert!(NotifyConfig::from_toml(b"topic_file = \"relative/topic\"\n").is_err());
        for server in ["http://ntfy.sh", "https://u:p@ntfy.sh", "https://ntfy.sh/x", "https://ntfy.sh/?a=1", "ftp://x"]
        {
            let doc = format!("server = \"{server}\"\ntopic_file = \"/t\"\n");
            assert_eq!(NotifyConfig::from_toml(doc.as_bytes()).unwrap_err().code(), "notify_server_url", "{server}");
        }
        let labelled = b"topic_file = \"/t\"\nbrief_host_labels = true\n";
        assert_eq!(NotifyConfig::from_toml(labelled).unwrap_err().code(), "brief_labels_require_private_ntfy");
        let private = b"server = \"https://ntfy.lab.internal:8443\"\ntopic_file = \"/t\"\nbrief_host_labels = true\n";
        assert!(NotifyConfig::from_toml(private).unwrap().brief_host_labels);
        let slow = b"topic_file = \"/t\"\nrequest_timeout_ms = 30000\n";
        assert_eq!(NotifyConfig::from_toml(slow).unwrap_err().code(), "notify_config_timeouts");
        let json = br#"{"topic_file": "/t", "token_file": "/k"}"#;
        assert_eq!(NotifyConfig::from_json(json).unwrap().token_file, Some(PathBuf::from("/k")));
        assert!(NotifyConfig::from_json(br#"{"topic_file": "/t", "topic_file": "/u"}"#).is_err());
    }

    /// F1 (wave 6 qualify): the OD-7 guard compared the host with exactly `ntfy.sh`, so the
    /// fully-qualified spelling `ntfy.sh.` (and any name under ntfy.sh) passed with
    /// `brief_host_labels = true`, and machine names could go to the public server.
    #[test]
    fn brief_labels_are_refused_for_every_spelling_of_public_ntfy() {
        for server in [
            "https://ntfy.sh",
            "https://NTFY.SH",
            "https://ntfy.sh.",
            "https://NTFY.sh.:443",
            "https://www.ntfy.sh",
            "https://a.b.ntfy.sh.",
        ] {
            let doc = format!("server = \"{server}\"\ntopic_file = \"/t\"\nbrief_host_labels = true\n");
            assert_eq!(
                NotifyConfig::from_toml(doc.as_bytes()).unwrap_err().code(),
                "brief_labels_require_private_ntfy",
                "{server}"
            );
            // Without labels the same server stays a valid publication target.
            let plain = format!("server = \"{server}\"\ntopic_file = \"/t\"\n");
            assert!(NotifyConfig::from_toml(plain.as_bytes()).is_ok(), "{server}");
        }
        for server in ["https://ntfy.example.test", "https://notntfy.sh", "https://ntfy.sh.example.test."] {
            let doc = format!("server = \"{server}\"\ntopic_file = \"/t\"\nbrief_host_labels = true\n");
            assert!(NotifyConfig::from_toml(doc.as_bytes()).unwrap().brief_host_labels, "{server}");
        }
        assert!(is_public_ntfy_host("ntfy.sh."));
        assert!(is_public_ntfy_host("x.NTFY.sh"));
        assert!(is_public_ntfy_host("ntfy.sh.."));
        assert!(!is_public_ntfy_host("ntfy.shop"));
        assert!(!is_public_ntfy_host("xntfy.sh"));
        assert!(!is_public_ntfy_host(""));
    }

    #[test]
    fn config_rejects_nonliteral_origins_and_oversized_toml() {
        for url in [
            "https://exam\nple.test",
            "https://example.test\r\n",
            "https://example.test/\t",
            "https://example.test/hidden/..",
            "https://example.test\\",
            "https://@example.test",
            "https:example.test",
            "https:///example.test",
        ] {
            assert_eq!(parse_server(url, true).unwrap_err().code(), "notify_server_url", "{url:?}");
        }
        assert!(parse_server("https://[2001:db8::1]:8443/", true).is_ok());
        let mut doc = b"topic_file = \"/t\"\n#".to_vec();
        doc.resize(MAX_CONFIG_BYTES as usize, b'x');
        assert!(NotifyConfig::from_toml(&doc).is_ok());
        doc.push(b'x');
        assert_eq!(NotifyConfig::from_toml(&doc).unwrap_err().code(), "notify_config_format");
    }

    #[test]
    fn config_load_records_digest() {
        let dir = private_dir();
        let p = dir.path().join("notify.toml");
        write(&p, b"topic_file = \"/var/lib/spudguard/notify/topic\"\n", 0o644);
        let (cfg, sha) = NotifyConfig::load(&p).unwrap();
        assert_eq!(cfg.topic_file, PathBuf::from("/var/lib/spudguard/notify/topic"));
        assert_eq!(sha.len(), 64);
        write(&p, b"topic_file = \"/t\"\n", 0o666);
        assert!(NotifyConfig::load(&p).is_err());
    }
}
