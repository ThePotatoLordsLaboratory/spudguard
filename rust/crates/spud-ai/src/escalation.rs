//! Line 3 by choice: a second model of another family, or an external agent asked over a webhook.
//!
//! An external agent is somebody else's program (FXBot, OpenClaw or any other) that reads a
//! bounded packet about one case and may send advice back. **It is asked, never obeyed:**
//!
//! - the packet ([`EscalationPacket`]) says it is read-only and grants no authority, is checked
//!   before it leaves, and does not leave if it holds anything that looks like a secret;
//! - an answer that claims any authority, or holds a member it should not, is refused
//!   ([`parse_external_agent_reply`]), and one that is taken is advice for the owner to read. It is
//!   no second vote: [`ExternalAgentReply::agrees_with_line2`] must never count as the second
//!   model an action needs;
//! - where it goes is checked ([`validate_escalation_url`]), redirects are not followed, and at
//!   most so many leave in an hour ([`EscalationLimiter`]).
//!
//! The packet's three texts are the manager's own summaries, scrubbed by the caller of keys,
//! passwords, tokens and addresses (each replaced by a mark such as [`REDACTED_SECRET`]), and
//! checked again here before they leave. Nothing here logs one, or the secret.

use crate::error::{AiError, AiResult, ensure, reject};
use crate::evidence_v2::mask;
use crate::line_text::{code_ok, identifier_ok, paragraph_ok};
use crate::outbound::{self, Reach};
use crate::util::is_lower_hex;
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use spud_proto::strict::{self, Limits};
use spud_proto::types::{CaseId, Severity};
use spud_proto::{Value, canonical};
use spud_store::fs as store_fs;
use std::collections::VecDeque;
use std::fmt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

pub use crate::playbook_action::EXECUTION_AUTHORITY;

/// `schema` of an [`EscalationPacket`].
pub const ESCALATION_SCHEMA: &str = "spudguard.escalation.v1";
/// What a probe sends.
pub const PROBE_BODY: &str = "{\"schema\":\"spudguard.escalation.probe.v1\",\"kind\":\"connectivity_test\",\
     \"read_only\":true,\"execution_authority\":\"none\"}";
/// Longest summary, in characters: room for the alert's details, the playbook's checks and line
/// 1's and line 2's readings (Wave 38A; it was 400, which left an agent only the alert's codes).
pub const MAX_SUMMARY_CHARS: usize = 2400;
/// What a scrubber puts in a packet's text in place of a secret (a key, password or token). The
/// packet's check reads it as the masking mark ([`mask::MASK`]), so a key whose value it replaced
/// (`password=[redacted-secret]`) is not taken for a secret; glued to more text it is not.
pub const REDACTED_SECRET: &str = "[redacted-secret]";
/// Longest reason, in characters.
pub const MAX_REASON_CHARS: usize = 200;
/// Largest answer read, in bytes.
pub const MAX_REPLY_BYTES: usize = 16 * 1024;
/// Most of a probe's answer that is read, in bytes.
pub const MAX_PROBE_BYTES: usize = 4 * 1024;
/// Longest advice, in characters.
pub const MAX_ADVICE_CHARS: usize = 1000;
/// Most suggested checks.
pub const MAX_SUGGESTED_CHECKS: usize = 8;
/// Longest suggested check, in characters.
pub const MAX_CHECK_CHARS: usize = 200;
/// Most packets an hour, where the site does not say.
pub const DEFAULT_ESCALATIONS_PER_HOUR: u32 = 10;
/// Most packets an hour a site may allow. High enough that an operator running FXBot or a
/// local line 3 agent for every case is not held at sixty; the default stays far lower.
pub const MAX_ESCALATIONS_PER_HOUR: u32 = 600;
/// Longest secret, in bytes, and the shortest.
pub const MAX_SECRET_BYTES: usize = 512;
const MIN_SECRET_BYTES: usize = 16;
/// The HMAC's headers.
pub const TIMESTAMP_HEADER: &str = "x-spudguard-timestamp";
/// `sha256=` and the HMAC-SHA256, in hex, of the timestamp, a full stop and the body.
pub const SIGNATURE_HEADER: &str = "x-spudguard-signature-256";

const HOUR_SECS: i64 = 3600;
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const DEFAULT_TIMEOUT_SECS: u64 = 20;
const MAX_TIMEOUT_SECS: u64 = 60;

// ---------------------------------------------------------------------------------------------
// The choice.
// ---------------------------------------------------------------------------------------------

/// Who line 3 is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Line3TargetMode {
    /// A second model. It has to be of another family than line 2's.
    DistinctFamilyModel {
        /// Its id in the model profiles.
        model_id: String,
        /// Its family, by a name that tells it: `qwen`, `gpt-oss`.
        family: String,
    },
    /// An external agent.
    ExternalAgentWebhook(ExternalAgentConfig),
}

impl Line3TargetMode {
    /// Check the choice. `line2_model` is line 2's model, by a name that tells its family.
    pub fn validate(&self, line2_model: &str) -> AiResult<()> {
        match self {
            Line3TargetMode::DistinctFamilyModel { model_id, family } => {
                ensure(!model_id.trim().is_empty(), "invalid_line3_model")?;
                crate::line3_critic::check_line3_model(line2_model, model_id, family)
            }
            Line3TargetMode::ExternalAgentWebhook(config) => config.validate(),
        }
    }
}

/// Which program an external agent is. All are asked the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalAgentKind {
    /// FXBot.
    Fxbot,
    /// OpenClaw.
    Openclaw,
    /// Any other.
    Generic,
}

/// How an external agent knows that SpudGuard is asking. The secret is in a file of mode `0600`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExternalAgentAuth {
    /// `Authorization: Bearer <secret>`.
    BearerToken {
        /// Where the secret is.
        secret_file: PathBuf,
    },
    /// [`TIMESTAMP_HEADER`] and [`SIGNATURE_HEADER`]; the secret itself never leaves.
    HmacSha256 {
        /// Where the secret is.
        secret_file: PathBuf,
    },
}

impl ExternalAgentAuth {
    fn secret_file(&self) -> &Path {
        match self {
            ExternalAgentAuth::BearerToken { secret_file } | ExternalAgentAuth::HmacSha256 { secret_file } => {
                secret_file
            }
        }
    }
}

/// One external agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAgentConfig {
    /// The operator's name for it.
    pub label: String,
    /// Which program it is.
    pub kind: ExternalAgentKind,
    /// Where it listens ([`validate_escalation_url`]).
    pub url: String,
    /// How it knows who asks.
    pub auth: ExternalAgentAuth,
    /// Certificates to trust besides the caller's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// How long it has to answer, in seconds: from 1 to 60.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Most packets an hour: from 1 to [`MAX_ESCALATIONS_PER_HOUR`].
    #[serde(default = "default_per_hour")]
    pub max_per_hour: u32,
}

fn default_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_per_hour() -> u32 {
    DEFAULT_ESCALATIONS_PER_HOUR
}

impl ExternalAgentConfig {
    /// Check every member. Reads no file.
    pub fn validate(&self) -> AiResult<()> {
        ensure(paragraph_ok(&self.label, 64), "invalid_external_agent_label")?;
        validate_escalation_url(&self.url)?;
        ensure(self.auth.secret_file().is_absolute(), "invalid_external_agent_secret_file")?;
        ensure(self.ca_file.as_ref().is_none_or(|p| p.is_absolute()), "invalid_ca_file")?;
        ensure((1..=MAX_TIMEOUT_SECS).contains(&self.timeout_secs), "invalid_external_agent_timeout")?;
        EscalationLimiter::new(self.max_per_hour).map(|_| ())
    }
}

/// Check where an external agent listens: `https` to a public or private host, or plain `http`
/// to `127.0.0.1` or `[::1]`. No user name, password, query or fragment, and never an address
/// that is link-local (a cloud's metadata server), multicast or no machine's.
pub fn validate_escalation_url(text: &str) -> AiResult<reqwest::Url> {
    const BAD: &str = "invalid_escalation_url";
    let url = outbound::plain_url(text).filter(|u| u.query().is_none()).ok_or(AiError::rejected(BAD))?;
    if let Some(ip) = outbound::literal_host(&url) {
        ensure(outbound::address_ok(ip, Reach::Anywhere), BAD)?;
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if outbound::is_this_machine(&url) => Ok(url),
        "http" => reject("escalation_url_plain_http"),
        _ => reject(BAD),
    }
}

// ---------------------------------------------------------------------------------------------
// The secret.
// ---------------------------------------------------------------------------------------------

fn secret_ok(secret: &str) -> bool {
    (MIN_SECRET_BYTES..=MAX_SECRET_BYTES).contains(&secret.len()) && secret.bytes().all(|b| b.is_ascii_graphic())
}

/// Keep an external agent's secret: 16 to 512 visible ASCII characters. It can be replaced, and
/// nothing hands it back. The directory has to be the manager's own.
pub fn save_agent_secret(path: &Path, secret: &str) -> AiResult<()> {
    let secret = secret.trim();
    ensure(secret_ok(secret), "invalid_external_agent_secret")?;
    Ok(store_fs::write_private_file_atomic(path, secret.as_bytes())?)
}

/// Whether nobody but root and the manager can put another file in a secret's place: its
/// directory is one of theirs, no link, and only its owner may write in it.
fn secret_dir_ok(path: &Path) -> bool {
    let Some(Ok(dir)) = path.parent().map(std::fs::symlink_metadata) else { return false };
    let owned = dir.uid() == 0 || dir.uid() == store_fs::current_uid();
    dir.is_dir() && owned && store_fs::perm_bits(&dir) & 0o022 == 0
}

pub(crate) fn read_agent_secret(path: &Path) -> AiResult<Zeroizing<String>> {
    const BAD: &str = "invalid_external_agent_secret_file";
    ensure(secret_dir_ok(path), BAD)?;
    let rule = store_fs::ModeRule::OwnerOnly;
    let bytes = store_fs::read_private_file_bounded(path, MAX_SECRET_BYTES as u64, rule);
    let bytes = Zeroizing::new(bytes.map_err(|_| AiError::rejected(BAD))?);
    let secret = std::str::from_utf8(&bytes).map_err(|_| AiError::rejected(BAD))?.trim();
    ensure(secret_ok(secret), BAD)?;
    Ok(Zeroizing::new(secret.to_owned()))
}

// ---------------------------------------------------------------------------------------------
// The packet.
// ---------------------------------------------------------------------------------------------

/// All an external agent is told about a case. [`EscalationPacket::to_body`] checks it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationPacket {
    /// [`ESCALATION_SCHEMA`].
    pub schema: String,
    /// The case.
    pub case_id: String,
    /// Its severity.
    pub severity: Severity,
    /// The scenario, `[a-z0-9_]{3,64}`.
    pub scenario_code: String,
    /// SHA-256 of the evidence the lines judged.
    pub evidence_digest: String,
    /// What line 1 made of it, in one paragraph.
    pub line1_summary: String,
    /// What line 2 proposes, in one paragraph.
    pub line2_proposal_summary: String,
    /// Why it is asked.
    pub escalation_reason: String,
    /// When, as `2026-01-31T12:00:00Z`.
    pub created_at_utc: String,
    /// Always true.
    pub read_only_advisory: bool,
    /// Always [`EXECUTION_AUTHORITY`].
    pub execution_authority: String,
}

/// Parts of a text, in lower case, that only a secret has.
const SECRET_MARKS: [&str; 5] = ["-----begin", "bearer ", "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-"];

/// Whether a text says that it holds a secret.
fn holds_secret_mark(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SECRET_MARKS.iter().any(|mark| lower.contains(mark)) || (lower.contains("begin") && lower.contains("private key"))
}

/// The text with each [`REDACTED_SECRET`] that stands alone written as the masking mark, so the
/// masking reads a value a scrubber already replaced as replaced. One glued to more text (a
/// letter, a digit, or a mark a token is made of, or a full stop before more text) stays as it
/// is, and the masking judges what follows it as it would without it.
fn redaction_marks_as_mask(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(REDACTED_SECRET) {
        let (head, tail) = rest.split_at(at);
        let after = tail.get(REDACTED_SECRET.len()..).unwrap_or_default();
        let mut next = after.chars();
        let alone = match next.next() {
            None => true,
            Some('.') => next.next().is_none_or(char::is_whitespace),
            Some(c) => c.is_whitespace() || matches!(c, ')' | ']' | '}' | '>' | ',' | ';' | ':' | '|' | '"' | '\'' | '&'),
        };
        out.push_str(head);
        out.push_str(if alone { mask::MASK } else { REDACTED_SECRET });
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Whether a text would be refused as holding a secret ([`EscalationPacket::validate`]), the
/// packet's own ids aside: a secret's mark (a private key's header, `Bearer `, a public key's
/// type), or anything the masking would mask. [`REDACTED_SECRET`] standing alone is no secret.
/// For a caller that drops one part of a packet's text rather than the whole of it.
pub fn text_holds_secret(text: &str) -> bool {
    holds_secret_mark(text) || mask::mask(&redaction_marks_as_mask(text)).1 > 0
}

impl EscalationPacket {
    /// Check every member. A packet that claims an authority, or holds what looks like a secret,
    /// is refused.
    pub fn validate(&self) -> AiResult<()> {
        ensure(
            self.execution_authority == EXECUTION_AUTHORITY && self.read_only_advisory,
            "escalation_execution_authority",
        )?;
        ensure(self.schema == ESCALATION_SCHEMA, "invalid_escalation_schema")?;
        ensure(identifier_ok(&self.case_id), "invalid_escalation_case")?;
        ensure(code_ok(&self.scenario_code), "invalid_escalation_scenario")?;
        ensure(is_lower_hex(&self.evidence_digest, 64), "invalid_escalation_digest")?;
        let when = time::OffsetDateTime::parse(&self.created_at_utc, &time::format_description::well_known::Rfc3339);
        ensure(
            when.is_ok() && self.created_at_utc.ends_with('Z') && self.created_at_utc.len() <= 30,
            "invalid_escalation_time",
        )?;
        let texts = [
            (&self.line1_summary, MAX_SUMMARY_CHARS),
            (&self.line2_proposal_summary, MAX_SUMMARY_CHARS),
            (&self.escalation_reason, MAX_REASON_CHARS),
        ];
        ensure(texts.iter().all(|(text, max)| paragraph_ok(text, *max)), "invalid_escalation_text")?;
        let secret = self.case_id_is_secret() || texts.iter().any(|(text, _)| self.holds_secret(text));
        ensure(!secret, "escalation_secret")
    }

    /// Whether the case's id looks like a secret. One in the form SpudGuard gives its cases has a
    /// key's shape, and is none.
    fn case_id_is_secret(&self) -> bool {
        let ours = CaseId::parse(&self.case_id).is_ok();
        holds_secret_mark(&self.case_id) || (!ours && mask::mask(&self.case_id).1 > 0)
    }

    /// Whether a text holds what looks like a secret. Errs towards yes.
    fn holds_secret(&self, text: &str) -> bool {
        holds_secret_mark(text) || mask::mask(&redaction_marks_as_mask(&self.without_own_ids(text))).1 > 0
    }

    /// The text without the packet's own ids, which have the shape of a key and are none. Only
    /// where one stands alone in whitespace or outer framing punctuation, replaced by a benign
    /// placeholder so surrounding key/value pairs, URLs, base64 runs and commands stay intact.
    fn without_own_ids(&self, text: &str) -> String {
        let boundary = |c: char| {
            c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '"' | '\'' | '<' | '>')
        };
        // Only SpudGuard's own case ids have a key's shape and need replacing; any other valid
        // `case_id` already passed `case_id_is_secret` untouched.
        let case_goes = CaseId::parse(&self.case_id).is_ok();
        let own = |word: &str| word == self.evidence_digest || (case_goes && word == self.case_id);
        let mut out = String::with_capacity(text.len());
        for piece in text.split_inclusive(boundary) {
            let word = piece.trim_end_matches(boundary);
            let sep = piece.strip_prefix(word).unwrap_or_default();
            // Sentence-ending `.` or `:` is preserved outside the placeholder.
            let core = word.trim_end_matches(['.', ':']);
            let trail = word.strip_prefix(core).unwrap_or_default();
            if own(word) {
                out.push_str("ownid");
            } else if own(core) {
                out.push_str("ownid");
                out.push_str(trail);
            } else {
                out.push_str(word);
            }
            out.push_str(sep);
        }
        out
    }

    /// What is sent: canonical JSON of a packet that passes [`EscalationPacket::validate`].
    pub fn to_body(&self) -> AiResult<Vec<u8>> {
        self.validate()?;
        Ok(canonical::to_vec_serialize(self)?)
    }
}

// ---------------------------------------------------------------------------------------------
// The answer.
// ---------------------------------------------------------------------------------------------

/// How sure an external agent says it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryConfidence {
    /// `low`
    Low,
    /// `medium`
    Medium,
    /// `high`
    High,
}

/// An external agent's advice, for the owner to read. Untrusted text.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAgentReply {
    /// Always [`EXECUTION_AUTHORITY`].
    pub execution_authority: String,
    /// The advice.
    pub advisory_summary: String,
    /// How sure it says it is.
    pub confidence: AdvisoryConfidence,
    /// What it would look at.
    #[serde(default)]
    pub suggested_checks: Vec<String>,
    /// Whether it agrees with line 2. Advice: it is no vote.
    #[serde(default)]
    pub agrees_with_line2: Option<bool>,
}

/// Read an external agent's answer. One that claims an authority, or does not say that it claims
/// none, is refused before anything else in it is read.
pub fn parse_external_agent_reply(bytes: &[u8]) -> AiResult<ExternalAgentReply> {
    const BAD: &str = "invalid_external_agent_reply";
    ensure(bytes.len() <= MAX_REPLY_BYTES, "external_agent_reply_too_large")?;
    let limits = Limits::with_max_bytes(MAX_REPLY_BYTES).max_depth(4);
    let value = strict::parse(bytes, &limits).map_err(|_| AiError::rejected(BAD))?;
    ensure(value.as_object().is_some(), BAD)?;
    let claimed = value.get("execution_authority").and_then(Value::as_str);
    ensure(claimed == Some(EXECUTION_AUTHORITY), "external_agent_claims_authority")?;
    let reply: ExternalAgentReply = spud_proto::from_value(value).map_err(|_| AiError::rejected(BAD))?;
    // More than one line is fine here, and nothing else that does not show.
    ensure(paragraph_ok(&reply.advisory_summary.replace('\n', " "), MAX_ADVICE_CHARS), BAD)?;
    let checks = &reply.suggested_checks;
    ensure(checks.len() <= MAX_SUGGESTED_CHECKS && checks.iter().all(|c| paragraph_ok(c, MAX_CHECK_CHARS)), BAD)?;
    Ok(reply)
}

// ---------------------------------------------------------------------------------------------
// The limit.
// ---------------------------------------------------------------------------------------------

/// At most so many in any hour. Times are seconds since 1970, from the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscalationLimiter {
    max: usize,
    /// When each of the last hour's left, oldest first.
    sent: VecDeque<i64>,
    latest: i64,
}

impl EscalationLimiter {
    /// From 1 to [`MAX_ESCALATIONS_PER_HOUR`].
    pub fn new(max_per_hour: u32) -> AiResult<Self> {
        ensure((1..=MAX_ESCALATIONS_PER_HOUR).contains(&max_per_hour), "invalid_escalation_rate")?;
        Ok(EscalationLimiter { max: max_per_hour as usize, sent: VecDeque::new(), latest: i64::MIN })
    }

    /// Take one, or refuse. A clock that goes back frees nothing.
    pub fn try_acquire(&mut self, now: i64) -> AiResult<()> {
        self.latest = self.latest.max(now);
        while self.sent.front().is_some_and(|t| self.latest.saturating_sub(*t) >= HOUR_SECS) {
            self.sent.pop_front();
        }
        ensure(self.sent.len() < self.max, "escalation_rate_limit")?;
        self.sent.push_back(self.latest);
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// The link.
// ---------------------------------------------------------------------------------------------

/// One external agent, ready to be asked.
pub struct ExternalAgentLink {
    config: ExternalAgentConfig,
    url: reqwest::Url,
    secret: Zeroizing<String>,
    http: reqwest::Client,
    limiter: Mutex<EscalationLimiter>,
}

impl fmt::Debug for ExternalAgentLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalAgentLink").field("label", &self.config.label).finish_non_exhaustive()
    }
}

/// What came of asking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscalationOutcome {
    /// The advice.
    pub reply: ExternalAgentReply,
    /// How long it took.
    pub latency_ms: u64,
}

impl ExternalAgentLink {
    /// Check the configuration, read the secret, and make the client. `https` is refused where
    /// `roots` and the `ca_file` leave nothing to check a certificate against.
    pub fn new(config: ExternalAgentConfig, roots: rustls::RootCertStore) -> AiResult<Self> {
        config.validate()?;
        let url = validate_escalation_url(&config.url)?;
        let roots = outbound::trust_roots(roots, config.ca_file.as_deref())?;
        ensure(url.scheme() == "http" || !roots.is_empty(), "escalation_needs_certificate_check")?;
        let secret = read_agent_secret(config.auth.secret_file())?;
        let http = outbound::client(roots, Reach::Anywhere, Duration::from_secs(config.timeout_secs))?;
        let limiter = Mutex::new(EscalationLimiter::new(config.max_per_hour)?);
        Ok(ExternalAgentLink { config, url, secret, http, limiter })
    }

    /// The configuration.
    pub fn config(&self) -> &ExternalAgentConfig {
        &self.config
    }

    /// Send one case and read the advice. A packet that does not pass its check does not leave,
    /// and does not count against the hour.
    pub async fn escalate(&self, packet: &EscalationPacket, now: i64) -> AiResult<EscalationOutcome> {
        let body = packet.to_body()?;
        // A limit that cannot be read is a limit that is reached.
        self.limiter.lock().map_err(|_| AiError::rejected("escalation_rate_limit"))?.try_acquire(now)?;
        let began = Instant::now();
        let timeout = Duration::from_secs(self.config.timeout_secs);
        let response = self.post(body, now, timeout).await?;
        status_ok(response.status())?;
        let bytes = outbound::bounded_body(
            response,
            MAX_REPLY_BYTES,
            "external_agent_unreachable",
            "external_agent_reply_too_large",
        )
        .await?;
        Ok(EscalationOutcome { reply: parse_external_agent_reply(&bytes)?, latency_ms: millis(began) })
    }

    /// See whether the agent answers. It is told nothing.
    pub async fn probe(&self, now: i64) -> AgentLinkProbeResult {
        let began = Instant::now();
        let mut result = AgentLinkProbeResult { reachable: false, http_status: None, latency_ms: 0, error_code: None };
        match self.post(PROBE_BODY.into(), now, PROBE_TIMEOUT).await {
            Err(e) => result.error_code = Some(e.code()),
            Ok(response) => {
                result.reachable = true;
                result.http_status = Some(response.status().as_u16());
                let status = status_ok(response.status());
                let read = outbound::bounded_body(
                    response,
                    MAX_PROBE_BYTES,
                    "external_agent_unreachable",
                    "external_agent_reply_too_large",
                );
                let read = read.await.map(|_| ());
                result.error_code = status.and(read).err().map(|e| e.code());
            }
        }
        result.latency_ms = millis(began);
        result
    }

    async fn post(&self, body: Vec<u8>, now: i64, timeout: Duration) -> AiResult<reqwest::Response> {
        let headers = self.headers(&body, now)?;
        let request = self.http.post(self.url.clone()).headers(headers).timeout(timeout).body(body);
        request.send().await.map_err(|_| AiError::rejected("external_agent_unreachable"))
    }

    fn headers(&self, body: &[u8], now: i64) -> AiResult<HeaderMap> {
        let hidden = |text: &str| -> AiResult<HeaderValue> {
            let mut value =
                HeaderValue::from_str(text).map_err(|_| AiError::rejected("invalid_external_agent_secret"))?;
            value.set_sensitive(true);
            Ok(value)
        };
        let mut headers = HeaderMap::new();
        headers.insert(reqwest::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(reqwest::header::ACCEPT, HeaderValue::from_static("application/json"));
        match &self.config.auth {
            ExternalAgentAuth::BearerToken { .. } => {
                let bearer = Zeroizing::new(format!("Bearer {}", self.secret.as_str()));
                headers.insert(reqwest::header::AUTHORIZATION, hidden(&bearer)?);
            }
            ExternalAgentAuth::HmacSha256 { .. } => {
                let at = now.to_string();
                let signature = hidden(&sign(self.secret.as_bytes(), &at, body)?)?;
                headers.insert(HeaderName::from_static(TIMESTAMP_HEADER), HeaderValue::from(now));
                headers.insert(HeaderName::from_static(SIGNATURE_HEADER), signature);
            }
        }
        Ok(headers)
    }
}

/// [`SIGNATURE_HEADER`]'s value.
pub(crate) fn sign(secret: &[u8], at: &str, body: &[u8]) -> AiResult<String> {
    let mut mac =
        Hmac::<sha2::Sha256>::new_from_slice(secret).map_err(|_| AiError::rejected("invalid_external_agent_secret"))?;
    mac.update(at.as_bytes());
    mac.update(b".");
    mac.update(body);
    Ok(format!("sha256={}", hex::encode(mac.finalize().into_bytes())))
}

fn status_ok(status: reqwest::StatusCode) -> AiResult<()> {
    match status.as_u16() {
        200 => Ok(()),
        300..=399 => reject("external_agent_redirect_refused"),
        401 | 403 => reject("external_agent_refused_auth"),
        429 => reject("external_agent_busy"),
        _ => reject("external_agent_http_error"),
    }
}

fn millis(began: Instant) -> u64 {
    u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// What a connectivity test found. It holds nothing the agent said, and no secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AgentLinkProbeResult {
    /// Something answered over HTTP.
    pub reachable: bool,
    /// How.
    pub http_status: Option<u16>,
    /// How long it took.
    pub latency_ms: u64,
    /// What is wrong, if anything: `None` means the link works.
    pub error_code: Option<&'static str>,
}

/// Test an external agent's configuration and whether it answers, within 8 seconds. It is told
/// nothing, and the test does not count against the hour.
pub async fn probe_agent_link(
    config: &ExternalAgentConfig,
    roots: rustls::RootCertStore,
    now: i64,
) -> AgentLinkProbeResult {
    match ExternalAgentLink::new(config.clone(), roots) {
        Ok(link) => link.probe(now).await,
        Err(e) => {
            AgentLinkProbeResult { reachable: false, http_status: None, latency_ms: 0, error_code: Some(e.code()) }
        }
    }
}
