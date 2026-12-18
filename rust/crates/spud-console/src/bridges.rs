//! What the console asks of the program that runs it, for the parts of the AI and models page, the
//! Settings page, a case page and the Backups page that reach beyond the console's own files: a
//! sign-in at a model provider, a test of an external agent's address, a test notification, a
//! case as one document to keep, and a check of the backups.
//!
//! Each is an optional trait object in [`UiBridges`]. Nothing is wired by default
//! ([`UiBridges::default`]): the page then says the part is not connected and offers nothing to
//! press. The offline demo wires [`demo`], a made-up set that connects to nothing.
//!
//! Rules every bridge keeps, and the console checks again on its side:
//!
//! - **No secret comes back.** A provider's token, an agent's secret, a notification topic never
//!   appear in an answer. What comes back is a state, a code of `[a-z0-9_]`, a count or a time.
//! - **The console decides who may ask.** A bridge is called only after the signed-in session,
//!   its CSRF token, the 14-day sign-in rule and (but for the read-only export) the admin unlock
//!   have been checked, and after the rate limit of its form was taken.
//! - **A bridge may take seconds.** It is called on the blocking pool, under a place of its own,
//!   never under a page's.

use std::path::PathBuf;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::owner_requests::{AgentAuth, Connector, Line3Target};

/// Why a bridge could not do what was asked: a stable code of `[a-z0-9_]`, never a sentence and
/// never anything a provider said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeError(pub &'static str);

impl BridgeError {
    /// The code, or `bridge_failed` for one that is not a code.
    pub fn code(&self) -> &'static str {
        if crate::validate::is_code(self.0) { self.0 } else { "bridge_failed" }
    }

    /// What a bridge that is not wired, or does not do this, says.
    pub const fn not_supported(code: &'static str) -> Self {
        BridgeError(code)
    }
}

// ------------------------------------------------------------------ sign-in at a model provider

/// How a provider signs a person in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthFlow {
    /// The browser goes to the provider and comes back with a code (PKCE).
    Pkce,
    /// A short code is typed at the provider's page on any device (the device flow).
    Device,
}

/// A sign-in that was started and is not finished.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthPending {
    /// Where to go to finish it: an `https://` address at the provider. Shown as a link the
    /// person follows themselves; the console never fetches it.
    pub verification_uri: String,
    /// The code to type there (the device flow). It is not a credential: it names this attempt.
    pub user_code: Option<String>,
    /// Seconds until the attempt lapses.
    pub expires_in_secs: u64,
}

/// One provider as the page shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthProvider {
    /// Its id: `[a-z0-9_]{1,64}`.
    pub id: String,
    /// Its name.
    pub name: String,
    /// How it signs in.
    pub flow: OAuthFlow,
    /// Whether a token is held for it now.
    pub connected: bool,
    /// The account's public label at the provider, if it gave one. Never a token.
    pub account: Option<String>,
    /// A sign-in that is under way.
    pub pending: Option<OAuthPending>,
}

/// What asking a provider whether a sign-in finished gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthPoll {
    /// Signed in: a token is held.
    Connected,
    /// Not finished yet.
    Pending,
    /// The attempt lapsed.
    Expired,
    /// The person, or the provider, said no.
    Denied,
}

/// Sign-in at model providers (OpenRouter by PKCE, GitHub by the device flow, and whatever
/// `oauth-providers.toml` configures). The bridge holds every token and every verifier; the
/// console holds none and is never given one.
pub trait OAuthUiBridge: Send + Sync {
    /// Every provider, in the order to show them.
    fn providers(&self) -> Vec<OAuthProvider>;
    /// Start a sign-in at `provider`. What to show is then in [`OAuthProvider::pending`].
    fn start(&self, provider: &str) -> Result<OAuthPending, BridgeError>;
    /// Ask whether the sign-in at `provider` finished.
    fn poll(&self, provider: &str) -> Result<OAuthPoll, BridgeError>;
    /// Finish a PKCE sign-in with the address the browser came back to.
    fn finish_paste(&self, _provider: &str, _pasted: &str) -> Result<OAuthPoll, BridgeError> {
        Err(BridgeError("oauth_browser_flow_not_offered"))
    }
    /// Forget the token held for `provider`.
    fn disconnect(&self, provider: &str) -> Result<(), BridgeError>;
}

// ------------------------------------------------------------------------ line 3's external agent

/// One address to try. The secret, if any, is wiped when this is dropped.
pub struct AgentLinkProbe {
    /// Which connector.
    pub connector: Connector,
    /// The address, already checked ([`crate::owner_requests::is_agent_url`]): `https://`, or
    /// `http://127.0.0.1:<port>` (an SSH tunnel).
    pub url: String,
    /// How a request is signed.
    pub auth: AgentAuth,
    /// The secret to sign with, typed in the form or read from its file.
    pub secret: Option<Zeroizing<String>>,
}

/// What trying an address gave. Nothing the agent said is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentLinkResult {
    /// Whether it answered at all.
    pub reachable: bool,
    /// Its HTTP status, if it answered.
    pub status: Option<u16>,
    /// How long it took, in milliseconds.
    pub latency_ms: u64,
    /// Why not, as a code.
    pub error_code: Option<String>,
}

/// Line 3's target: what is in force, and a test of an external agent's address.
pub trait AgentLinkUiBridge: Send + Sync {
    /// What line 3 asks now, as the manager has it. `None`: not known.
    fn current(&self) -> Option<Line3Target>;
    /// Try an address once: one small request that asks for nothing and changes nothing.
    fn test(&self, probe: &AgentLinkProbe) -> AgentLinkResult;
}

// ---------------------------------------------------------------------------- a test notification

/// What sending a test notification gave. Never the topic, the address or a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotifyTestResult {
    /// Whether the provider took the message. That is not the phone showing it.
    pub accepted: bool,
    /// The provider's kind, as a code (`ntfy`, `pushover`).
    pub provider: Option<String>,
    /// Why not, as a code.
    pub error_code: Option<String>,
}

/// One test notification to the owner's phone.
pub trait NotifyTestUiBridge: Send + Sync {
    /// Send one message that says it is a test.
    fn send_test(&self) -> NotifyTestResult;
}

// ------------------------------------------------------------------------ a case as one document

/// A case as one document to keep.
#[derive(Clone, Debug, PartialEq)]
pub struct CaseExport {
    /// The document. The manager has taken out what must not leave; the console adds nothing.
    pub document: serde_json::Value,
}

/// A case as one document, written by the manager.
///
/// Wave 35G adds the community share: the case as a sanitized bundle the owner may paste into
/// the project's "Share a Sanitized Case" issue template. Opt-in, read-only, never uploaded by
/// SpudGuard. Both methods have defaults that offer nothing, so a bridge that predates them
/// still builds.
pub trait CaseExportUiBridge: Send + Sync {
    /// The document of `case_id` (`evt-` and 64 hex digits). `Ok(None)`: no store holds the case.
    fn export(&self, case_id: &str) -> Result<Option<CaseExport>, BridgeError>;

    /// The sanitized community bundle of one case, scrubbed by the manager. The bridge fails
    /// closed (an error, never a bundle) when anything private survives its scrub.
    fn export_community_case(&self, _req: &CommunityExportRequest) -> Result<CommunityExportArtifact, BridgeError> {
        Err(BridgeError::not_supported("community_export_disabled"))
    }

    /// Whether the community share is offered at all.
    fn community_export_enabled(&self) -> bool {
        false
    }

    /// Up to [`MAX_COMMUNITY_BATCH_CASES`] cases as one sanitized `.jsonl` batch to share
    /// (Wave 38B), scrubbed by the manager case by case. Offered with the community share
    /// ([`Self::community_export_enabled`]); read-only, never uploaded. A case that still leaks
    /// is left out and counted, never included.
    fn export_community_batch(
        &self,
        _req: &CommunityBatchExportRequest,
    ) -> Result<CommunityBatchExportArtifact, BridgeError> {
        Err(BridgeError::not_supported("community_batch_disabled"))
    }
}

/// The contribution kinds a community bundle may be filed as: code and label.
pub const COMMUNITY_CONTRIBUTION_KINDS: [(&str, &str); 5] = [
    ("false_positive", "False positive"),
    ("true_attack", "Confirmed attack"),
    ("routine_pattern", "Routine pattern"),
    ("playbook_outcome", "Playbook outcome"),
    ("model_feedback", "AI model feedback"),
];

/// What the owner ruled of the case, as a community bundle names it: code and label.
pub const COMMUNITY_OWNER_RULINGS: [(&str, &str); 4] = [
    ("unruled", "Not ruled yet"),
    ("safe_routine", "Safe routine activity"),
    ("needs_look", "Needs a closer look"),
    ("suspicious", "Suspicious activity"),
];

/// Longest note for the community, in characters.
pub const MAX_COMMUNITY_NOTE_CHARS: usize = 600;
/// Most extra private terms to strip.
pub const MAX_COMMUNITY_TERMS: usize = 32;
/// Longest extra private term, in characters.
pub const MAX_COMMUNITY_TERM_CHARS: usize = 64;
/// Longest bundle served (JSON or Markdown), in bytes.
pub const MAX_COMMUNITY_BUNDLE_BYTES: usize = 256 * 1024;
/// Most redaction kinds a bundle's breakdown names.
pub const MAX_COMMUNITY_TALLIES: usize = 32;

/// One case asked for as a community bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunityExportRequest {
    /// `evt-` and 64 hex digits.
    pub case_id: String,
    /// One of [`COMMUNITY_CONTRIBUTION_KINDS`].
    pub contribution_kind: String,
    /// One of [`COMMUNITY_OWNER_RULINGS`].
    pub owner_ruling: String,
    /// A short note for the community, scrubbed by the bridge like everything else.
    pub operator_context: Option<String>,
    /// More words to strip besides what the scrub knows (a site name, a person's name).
    pub extra_private_terms: Vec<String>,
}

/// The sanitized bundle, as the page shows it and as the files to keep carry it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunityExportArtifact {
    /// The bundle as JSON.
    pub json: String,
    /// The bundle as Markdown, ready for the issue template.
    pub markdown: String,
    /// SHA-256 of the canonical bundle, lowercase hex.
    pub bundle_sha256: String,
    /// How many values the scrub replaced.
    pub redaction_total: usize,
    /// How many of each kind, as a code (`ip`, `mac`, `host_name`, `user_name`, `home_path`,
    /// `domain`, `key`, `email`, `extra_term`) and a count; empty when the bridge gives no
    /// breakdown. When given, the counts add up to [`Self::redaction_total`] (Wave 36A).
    pub redaction_tallies: Vec<(String, usize)>,
    /// One line about the case, scrubbed.
    pub summary_line: String,
    /// What the owner must know before sharing.
    pub privacy_notice: String,
    /// What a person checks before pasting.
    pub checklist: Vec<String>,
}

/// Whether `code` is a contribution kind of [`COMMUNITY_CONTRIBUTION_KINDS`].
pub fn is_contribution_kind(code: &str) -> bool {
    COMMUNITY_CONTRIBUTION_KINDS.iter().any(|(c, _)| *c == code)
}

/// Whether `code` is an owner ruling of [`COMMUNITY_OWNER_RULINGS`].
pub fn is_owner_ruling(code: &str) -> bool {
    COMMUNITY_OWNER_RULINGS.iter().any(|(c, _)| *c == code)
}

/// Why a bundle the bridge gave may not be shown: `None` when it may. The console checks again
/// what the bridge promised: bounded, of its shape, and nothing private left that the console's
/// own check finds (an IP address of any range, an internal host name, a MAC, a home folder, an
/// e-mail address, a credential or key material; see `private_survives`).
pub fn community_artifact_refusal(a: &CommunityExportArtifact) -> Option<&'static str> {
    if a.json.len() > MAX_COMMUNITY_BUNDLE_BYTES || a.markdown.len() > MAX_COMMUNITY_BUNDLE_BYTES {
        return Some("community_export_too_large");
    }
    if !crate::validate::is_sha256_hex(&a.bundle_sha256) {
        return Some("community_export_invalid");
    }
    if serde_json::from_str::<serde_json::Value>(&a.json).is_err() {
        return Some("community_export_invalid");
    }
    // The breakdown, when given, is of codes, bounded, and adds up to the total it breaks down.
    let tallies_fine = a.redaction_tallies.len() <= MAX_COMMUNITY_TALLIES
        && a.redaction_tallies.iter().all(|(code, _)| crate::validate::is_code(code))
        && (a.redaction_tallies.is_empty()
            || a.redaction_tallies.iter().try_fold(0usize, |sum, (_, n)| sum.checked_add(*n))
                == Some(a.redaction_total));
    if !tallies_fine {
        return Some("community_export_invalid");
    }
    let texts = [a.json.as_str(), a.markdown.as_str(), a.summary_line.as_str(), a.privacy_notice.as_str()];
    let survived = texts.into_iter().chain(a.checklist.iter().map(String::as_str)).any(private_survives);
    survived.then_some("community_export_private_data")
}

/// The digest of exactly what a preview showed of a bundle: its SHA-256, its JSON and its
/// Markdown, each length-prefixed, under a domain tag. A download is served only when the bundle
/// built for it has this same digest (`expected_sha256` of the preview's download buttons), so
/// the file kept is byte for byte the text that was reviewed (Wave 36A, Astra P1 #5).
pub fn community_review_sha256(a: &CommunityExportArtifact) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"spudguard.community-review.v1\0");
    for part in [a.bundle_sha256.as_bytes(), a.json.as_bytes(), a.markdown.as_bytes()] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    hex::encode(h.finalize())
}

/// Whether `text` still holds something private: anything [`crate::redact`] would replace except
/// a host path (key material, a credential, an e-mail address, a MAC, an IP address of any range,
/// an internal host name), an IPv4 or IPv6 literal of any range, a home folder that is not a
/// marker, or a secret given to a command-line flag. The text is read twice, as it stands and
/// with its JSON escapes undone, and only the exact words a bundle is made of are put aside first
/// ([`neutral_view`]): its pseudonyms, digests, schema names and key names. Redaction markers need
/// no help: [`crate::redact`] never matches one (Wave 39J, Astra R7 P1 #4).
fn private_survives(text: &str) -> bool {
    let raw = neutral_view(text);
    if sensitive_in(&raw) {
        return true;
    }
    // Undo JSON escapes only when there are any: a bundle's text inside its JSON is read as it is.
    text.contains('\\') && sensitive_in(&neutral_view(&json_unescaped(text)))
}

/// Whether a view of a bundle holds anything private: anything [`crate::redact`] would replace but
/// a host path ([`crate::redact::finds_beyond_paths`], the same passes stopping at the first
/// match), an IP literal, a home folder or a secret given to a flag.
fn sensitive_in(view: &str) -> bool {
    crate::redact::finds_beyond_paths(view) || any_ip_address(view) || home_folder(view) || secret_flag(view)
}

/// The key names of a community case, a batch header and the demo's bundles, as JSON writes them
/// (`"credentials": 3` is a count, not a credential).
const BUNDLE_KEYS: [&str; 55] = [
    "ai_verdict_summary",
    "batch_sha256",
    "bundle_sha256",
    "case_count",
    "case_date_utc",
    "case_pseudonym",
    "case_schema",
    "contribution_kind",
    "credentials",
    "email_addresses",
    "evidence_digest",
    "exact_times",
    "exported_day_utc",
    "extra_terms",
    "filter",
    "home_paths",
    "host_pseudonym",
    "hosts_and_accounts",
    "ip_addresses",
    "known_names",
    "limitation",
    "line1_disposition",
    "line2_disposition",
    "line3_disposition",
    "line3_why",
    "links_defanged",
    "long_hex",
    "mac_addresses",
    "omitted_for_size_count",
    "operator_context",
    "os_family",
    "owner_ruling",
    "playbook_outcome",
    "privacy_notice",
    "private_domains",
    "redaction_counts",
    "redaction_total",
    "redactions_summary",
    "review_checklist",
    "rule_codes",
    "sample_data",
    "schema",
    "scrub_totals",
    "secrets_and_keys",
    "severity",
    "site_terms",
    "skipped_invalid_count",
    "skipped_leak_count",
    "spudguard_version",
    "state",
    "summary_lines",
    "timeline_notes",
    "timestamps",
    "total",
    "user_paths",
];

/// Whether every name of `keys` sorts strictly before the next, byte by byte: what
/// [`slice::binary_search`] needs of [`BUNDLE_KEYS`].
const fn strictly_sorted(keys: &[&str]) -> bool {
    match keys.split_first() {
        Some((first, rest)) => match rest.split_first() {
            Some((second, _)) => bytes_before(first.as_bytes(), second.as_bytes()) && strictly_sorted(rest),
            None => true,
        },
        None => true,
    }
}

/// Whether `a` sorts strictly before `b`, as `str`'s order compares them.
const fn bytes_before(a: &[u8], b: &[u8]) -> bool {
    match (a.split_first(), b.split_first()) {
        (Some((x, a)), Some((y, b))) => *x < *y || (*x == *y && bytes_before(a, b)),
        (None, Some(_)) => true,
        _ => false,
    }
}
const _: () = assert!(strictly_sorted(&BUNDLE_KEYS), "BUNDLE_KEYS must stay strictly sorted for its binary search");

/// Fixed words a bundle is made of, and what the check reads instead. `site-redacted` is the
/// site-term pseudonym; `localhost` names no machine of any site.
const BUNDLE_WORDS: [(&str, &str); 6] = [
    ("spudguard.community-case-batch.v1", "schema"),
    ("spudguard.community-case.v1", "schema"),
    ("site-redacted.invalid", "placeholder"),
    ("example.invalid", "placeholder"),
    ("site-redacted", "placeholder"),
    ("localhost", "loopback"),
];

/// The labels a bundle's own SHA-256 follows (JSON keys, the Markdown row and the demo's line).
const DIGEST_LABELS: [&str; 4] = ["bundle_sha256", "batch_sha256", "evidence_digest", "Bundle SHA-256"];

/// Whether `c` continues a word, a name, an address or a path, so that a bundle word next to it
/// is part of something else and is left to the check.
fn joins(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '.' | '-' | '/' | '\\' | '@' | ':' | '%' | '+')
}

/// `text` with the exact words of a bundle put aside: a known key name (`"credentials":`), a
/// pseudonym (`host-`, `ip-`, `user-` or `case-` and eight lowercase hex digits), the bundle's
/// own 64-hex SHA-256 after its label, the schema names and the placeholders. Each stands alone
/// (nothing that [`joins`] on either side), so `host-a1b2c3d4.lan`, or a `user-` pseudonym used as
/// a home folder's name, stay as they are and the check still finds them. One pass, no allocation beyond the output.
///
/// What lies between two bundle words is copied in one piece, and [`bundle_word`] is asked only
/// where one can begin ([`may_begin_bundle_word`]) (Wave 39N).
fn neutral_view(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut i = 0;
    let mut prev: Option<char> = None;
    // An ASCII byte is its character; only a longer one is decoded.
    while let Some(c) = text.as_bytes().get(i).and_then(|b| {
        if b.is_ascii() { Some(char::from(*b)) } else { text.get(i..).and_then(|rest| rest.chars().next()) }
    }) {
        let open = prev.is_none_or(|p| !joins(p));
        if let Some((len, instead)) = may_begin_bundle_word(c, open).then(|| bundle_word(text, i, c, open)).flatten() {
            out.push_str(text.get(copied..i).unwrap_or_default());
            out.push_str(instead);
            prev = text.get(..i + len).and_then(|done| done.chars().next_back());
            i += len;
            copied = i;
        } else {
            prev = Some(c);
            i += c.len_utf8();
        }
    }
    out.push_str(text.get(copied..).unwrap_or_default());
    out
}

/// Whether [`bundle_word`] can find a word at a character `c`: a key name begins with `"`; with
/// nothing joined before it, a word of [`BUNDLE_WORDS`] (in any case) with `s`, `e` or `l`, a
/// pseudonym with `h`, `i`, `u` or `c`, and a digest with a lowercase hex digit.
fn may_begin_bundle_word(c: char, open: bool) -> bool {
    c == '"' || (open && matches!(c, 's' | 'S' | 'e' | 'E' | 'l' | 'L' | 'h' | 'i' | 'u' | 'c' | '0'..='9' | 'a'..='f'))
}

/// The bundle word at byte `i` of `text` (which starts with `c`): its length and what to read
/// instead. `open`: nothing that [`joins`] comes before it.
fn bundle_word(text: &str, i: usize, c: char, open: bool) -> Option<(usize, &'static str)> {
    let rest = text.get(i..)?;
    let closed = |len: usize| rest.get(len..).and_then(|after| after.chars().next()).is_none_or(|n| !joins(n));
    let lower_hex =
        |s: &str, n: usize| s.len() >= n && s.bytes().take(n).all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if c == '"' {
        // A key name: `"credentials":` reads as `"":`.
        let body = rest.get(1..)?;
        let n = body.bytes().take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_').count();
        let key = body.get(..n)?;
        let after = body.get(n..)?.strip_prefix('"')?;
        return (n > 0 && after.trim_start_matches(' ').starts_with(':') && BUNDLE_KEYS.binary_search(&key).is_ok())
            .then_some((n + 2, "\"\""));
    }
    if !open {
        return None;
    }
    for (word, instead) in BUNDLE_WORDS {
        if rest.get(..word.len()).is_some_and(|w| w.eq_ignore_ascii_case(word)) && closed(word.len()) {
            return Some((word.len(), instead));
        }
    }
    for prefix in ["host-", "ip-", "user-", "case-"] {
        if let Some(tail) = rest.strip_prefix(prefix)
            && lower_hex(tail, 8)
            && closed(prefix.len() + 8)
        {
            return Some((prefix.len() + 8, "pseudonym"));
        }
    }
    let labelled = || {
        text.get(..i).is_some_and(|before| {
            DIGEST_LABELS.iter().any(|l| before.trim_end_matches(['"', ':', ' ', '`', '|']).ends_with(l))
        })
    };
    (lower_hex(rest, 64) && closed(64) && labelled()).then_some((64, "digest"))
}

/// `text` with its JSON string escapes undone (`\"`, `\\`, `\/`, `\uXXXX`, and `\n`, `\r`, `\t`
/// as a blank), so an escaped quote cannot hide a value and `@` cannot hide an `@`. Anything
/// else after a backslash is kept as it is.
fn json_unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some(e @ ('"' | '\\' | '/')) => {
                chars.next();
                out.push(e);
            }
            Some('n' | 'r' | 't') => {
                chars.next();
                out.push(' ');
            }
            Some('u') => {
                let hex: String = chars.clone().skip(1).take(4).collect();
                match u32::from_str_radix(&hex, 16).ok().filter(|_| hex.len() == 4).and_then(char::from_u32) {
                    Some(decoded) => {
                        chars.nth(4);
                        out.push(decoded);
                    }
                    None => out.push('\\'),
                }
            }
            _ => out.push('\\'),
        }
    }
    out
}

/// Whether `text` names a person's home folder that was not replaced by a marker, in any case and
/// after any run of separators (`/home//x`, `C:\\Users\\x` as a JSON string writes it).
///
/// Read in place, without a lowercase copy (Wave 39N): each prefix is ASCII and starts with a
/// separator, which never appears inside a multi-byte character, so comparing bytes without
/// regard to ASCII case finds exactly where the lowercase copy would; and lowering ASCII changes
/// neither a byte offset nor whether the next character is alphanumeric. Overlapping places are
/// looked at too, which changes nothing: where a prefix overlaps an earlier one, the earlier one's
/// name starts with a letter of the later one and was found already.
/// Each prefix starts with its separator, so only the places of a separator are looked at.
fn home_folder(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.iter().enumerate().filter(|(_, b)| matches!(b, b'/' | b'\\')).any(|(at, _)| {
        ["/home/", "/users/", "\\users\\", "/root/"].iter().any(|prefix| {
            let n = prefix.len();
            bytes.get(at..at + n).is_some_and(|w| w.eq_ignore_ascii_case(prefix.as_bytes()))
                && text
                    .get(at + n..)
                    .unwrap_or_default()
                    .trim_start_matches(['/', '\\'])
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.')
        })
    })
}

/// Whether `text` holds an IPv4 or IPv6 literal of any range (public, private, loopback, shared,
/// link-local, documentation): IPv4 as any run of digits and dots, IPv6 as a word of hex digits,
/// colons and dots (a zone after `%` and a label before a single `:` set aside) with at least two
/// colons and a hex digit.
///
/// A word shorter than the shortest address (`0.0.0.0`, seven characters) is not parsed: it could
/// not be one.
fn any_ip_address(text: &str) -> bool {
    // The words are of ASCII characters only, so they are cut from the bytes: a byte of a longer
    // character is never one of theirs. A word without two colons is no IPv6 word.
    let v4 = ascii_words(text, |b| b.is_ascii_digit() || b == b'.').any(|word| {
        let word = word.trim_matches('.');
        word.len() >= 7 && word.parse::<std::net::Ipv4Addr>().is_ok()
    });
    v4 || ascii_words(text, |b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'%'))
        .filter(|w| w.bytes().filter(|b| *b == b':').count() >= 2)
        .any(ipv6_word)
}

/// The longest runs of `text` of the ASCII bytes `keep` takes, as `str::split` at every other
/// character would give them, without the empty ones (which no check takes).
fn ascii_words(text: &str, keep: fn(u8) -> bool) -> impl Iterator<Item = &str> {
    let bytes = text.as_bytes();
    let mut at = 0;
    std::iter::from_fn(move || {
        while bytes.get(at).is_some_and(|b| !keep(*b)) {
            at += 1;
        }
        let start = at;
        while bytes.get(at).is_some_and(|b| keep(*b)) {
            at += 1;
        }
        (start < at).then(|| text.get(start..at)).flatten()
    })
}

/// Whether a word is an IPv6 literal, or a label, a single `:` and one.
fn ipv6_word(word: &str) -> bool {
    if word.bytes().filter(|b| *b == b':').count() < 2 {
        return false;
    }
    let literal = |s: &str| {
        let s = s.split('%').next().unwrap_or(s).trim_matches('.');
        s.matches(':').count() >= 2
            && s.bytes().any(|b| b.is_ascii_hexdigit())
            && s.parse::<std::net::Ipv6Addr>().is_ok()
    };
    let bytes = word.as_bytes();
    literal(word)
        || word.match_indices(':').any(|(at, _)| {
            let lone = bytes.get(at + 1) != Some(&b':') && (at == 0 || bytes.get(at - 1) != Some(&b':'));
            lone && word.get(at + 1..).is_some_and(literal)
        })
}

/// Whether `token` (after trimming surrounding quotes and trailing punctuation) is an exact
/// known redaction marker — never an arbitrary `<…>` or `[redacted-…]tail` prefix (Astra R8 P1 #4).
fn is_exact_redaction_marker(token: &str) -> bool {
    const MARKERS: [&str; 22] = [
        "<secret-redacted>",
        "<key-redacted>",
        "<ip-redacted>",
        "<host-redacted>",
        "<user-redacted>",
        "<mac-redacted>",
        "<email-redacted>",
        "<path-redacted>",
        "<link-redacted>",
        "<token-redacted>",
        "<redacted>",
        "[redacted-secret]",
        "[redacted-key]",
        "[redacted-ip]",
        "[redacted-host]",
        "[redacted-user]",
        "[redacted-mac]",
        "[redacted-email]",
        "[redacted-path]",
        "[redacted-token]",
        "[redacted]",
        "\u{2039}secret-redacted\u{203a}",
    ];
    let core = token.trim_end_matches(['"', '\'', '`', '\\', ',', ';', '.', ')', '}']);
    let core = if core.starts_with('[') { core } else { core.trim_end_matches(']') };
    MARKERS.iter().any(|m| core.eq_ignore_ascii_case(m))
}

/// Whether `text` gives a secret to a command-line flag with a blank instead of `=`
/// (`--password hunter2`, `--private-key x`, `--api-key x`, `--token x`, `--secret x`,
/// `-u name:pass`, `--user name:pass`, `--proxy-user name:pass`), which [`crate::redact`] reads as
/// two words. Only exact known redaction markers, the next flag, or (for user flags) a numeric
/// `uid:gid` are exempt (Astra R8 P1 #4).
fn secret_flag(text: &str) -> bool {
    const SECRET_FLAGS: [&str; 27] = [
        "password",
        "passwd",
        "pass",
        "pwd",
        "passphrase",
        "token",
        "secret",
        "api-key",
        "api_key",
        "apikey",
        "access-key",
        "access_key",
        "private-key",
        "private_key",
        "signing-key",
        "signing_key",
        "secret-key",
        "secret_key",
        "auth-token",
        "auth_token",
        "client-secret",
        "client_secret",
        "access-token",
        "access_token",
        "refresh-token",
        "webhook-secret",
        "credentials",
    ];
    const SECRET_SUFFIXES: [&str; 18] = [
        "-password",
        "_password",
        "-passwd",
        "_passwd",
        "-pass",
        "_pass",
        "-pwd",
        "_pwd",
        "-passphrase",
        "_passphrase",
        "-token",
        "_token",
        "-secret",
        "_secret",
        "-key",
        "_key",
        "-apikey",
        "_apikey",
    ];
    // Each word with the one after it, as `windows(2)` of the words would give them, without
    // collecting the words first (Wave 39N).
    let mut words = text.split_whitespace();
    let mut previous = words.next();
    words.any(|value| {
        let Some(flag) = previous.replace(value) else { return false };
        let flag = flag.trim_start_matches(['"', '\'', '`', '(', '[', '{', ',', ';', '|']);
        let Some(name) = flag.strip_prefix('-') else { return false };
        let long = name.strip_prefix('-');
        let value = value.trim_start_matches(['"', '\'', '`', '\\']);
        if value.is_empty() || value.starts_with('-') || is_exact_redaction_marker(value) {
            return false;
        }
        let credential = || {
            value.split_once(':').is_some_and(|(user, pass)| {
                !user.is_empty()
                    && !pass.is_empty()
                    && !(user.bytes().all(|b| b.is_ascii_digit())
                        && pass.trim_end_matches(['"', '\'', '`', ',', ';', '.']).bytes().all(|b| b.is_ascii_digit()))
            })
        };
        let is_secret_name = |lower: &str| {
            lower == "credential"
                || SECRET_FLAGS.contains(&lower)
                || SECRET_SUFFIXES.iter().any(|end| lower.ends_with(end))
        };
        match long {
            Some(long) => {
                let lower = long.to_ascii_lowercase();
                is_secret_name(&lower)
                    || (matches!(lower.as_str(), "user" | "proxy-user" | "proxy_user") && credential())
            }
            None => {
                let lower = name.to_ascii_lowercase();
                matches!(name, "u" | "U") && credential() || (lower.len() > 1 && is_secret_name(&lower))
            }
        }
    })
}

// ------------------------------------------------------------- community batch (38B)

/// Most cases in one community batch (owner direction, 2026-12-13).
pub const MAX_COMMUNITY_BATCH_CASES: u32 = 5_000;
/// How many cases the batch form asks for unless told otherwise.
pub const DEFAULT_COMMUNITY_BATCH_CASES: u32 = 500;
/// Longest batch served, in bytes.
pub const MAX_COMMUNITY_BATCH_BYTES: usize = 16 * 1024 * 1024;
/// The schema of a batch's first line.
pub const COMMUNITY_BATCH_SCHEMA: &str = "spudguard.community-case-batch.v1";
/// The schema of every other line.
pub const COMMUNITY_BATCH_CASE_SCHEMA: &str = "spudguard.community-case.v1";
/// Most lines a batch preview shows: the header and three cases.
pub const MAX_COMMUNITY_BATCH_PREVIEW_LINES: usize = 4;
/// Which cases a batch takes: code and label.
pub const COMMUNITY_BATCH_FILTERS: [(&str, &str); 4] = [
    ("all", "All recent cases"),
    ("ruled", "Ruled cases only"),
    ("high_critical", "High & critical only"),
    ("suspicious_or_look", "Suspicious & worth a look"),
];

/// Whether `code` is one of [`COMMUNITY_BATCH_FILTERS`].
pub fn is_batch_filter(code: &str) -> bool {
    COMMUNITY_BATCH_FILTERS.iter().any(|(c, _)| *c == code)
}

/// Many cases asked for as one sanitized batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunityBatchExportRequest {
    /// `1..=`[`MAX_COMMUNITY_BATCH_CASES`]: the newest that match, at most this many.
    pub limit: u32,
    /// One of [`COMMUNITY_BATCH_FILTERS`].
    pub filter: String,
    /// More words to strip from every case besides what the scrub knows.
    pub extra_private_terms: Vec<String>,
}

/// The sanitized batch, as the page previews it and as the file to keep carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunityBatchExportArtifact {
    /// [`COMMUNITY_BATCH_SCHEMA`].
    pub schema: String,
    /// Case lines in the file.
    pub case_count: usize,
    /// Cases left out because something private still survived their scrub.
    pub skipped_leak_count: usize,
    /// The filter's code.
    pub filter: String,
    /// SHA-256 of [`Self::jsonl`], lowercase hex.
    pub batch_sha256: String,
    /// The file: a header line, then one sanitized case per line.
    pub jsonl: String,
    /// The header line and the first cases, exactly as they are in the file.
    pub preview_lines: Vec<String>,
    /// How many of each kind the scrub replaced, as codes and counts (the kinds with none left
    /// out); they add up to [`Self::scrub_total`].
    pub scrub_totals: Vec<(String, usize)>,
    /// Everything the scrub replaced.
    pub scrub_total: usize,
    /// Bytes of [`Self::jsonl`].
    pub byte_len: usize,
}

/// Why a batch the bridge gave may not be shown or served: `None` when it may. The console checks
/// what the bridge promised again: bounded, of its shape, its digest true, its preview the start of
/// its file, and nothing in any line the console's own redaction would still replace.
pub fn community_batch_artifact_refusal(a: &CommunityBatchExportArtifact) -> Option<&'static str> {
    use sha2::{Digest, Sha256};
    if a.jsonl.len() > MAX_COMMUNITY_BATCH_BYTES || a.byte_len != a.jsonl.len() {
        return Some("community_batch_too_large");
    }
    let shape = a.schema == COMMUNITY_BATCH_SCHEMA
        && is_batch_filter(&a.filter)
        && a.case_count <= MAX_COMMUNITY_BATCH_CASES as usize
        && crate::validate::is_sha256_hex(&a.batch_sha256)
        && hex::encode(Sha256::digest(a.jsonl.as_bytes())) == a.batch_sha256
        && a.jsonl.ends_with('\n');
    if !shape {
        return Some("community_batch_invalid");
    }
    let tallies_fine = a.scrub_totals.len() <= MAX_COMMUNITY_TALLIES
        && a.scrub_totals.iter().all(|(code, _)| crate::validate::is_code(code))
        && (a.scrub_totals.is_empty()
            || a.scrub_totals.iter().try_fold(0usize, |sum, (_, n)| sum.checked_add(*n)) == Some(a.scrub_total));
    if !tallies_fine {
        return Some("community_batch_invalid");
    }
    let mut lines = 0usize;
    for (i, line) in a.jsonl.lines().enumerate() {
        let Some(schema) = json_object_schema(line) else {
            return Some("community_batch_invalid");
        };
        let wanted = if i == 0 { COMMUNITY_BATCH_SCHEMA } else { COMMUNITY_BATCH_CASE_SCHEMA };
        if schema.as_deref() != Some(wanted) {
            return Some("community_batch_invalid");
        }
        if private_survives(line) {
            return Some("community_batch_private_data");
        }
        lines += 1;
    }
    if lines != a.case_count + 1 {
        return Some("community_batch_invalid");
    }
    // The preview is the start of the file, line for line.
    let preview_fine = !a.preview_lines.is_empty()
        && a.preview_lines.len() <= MAX_COMMUNITY_BATCH_PREVIEW_LINES
        && a.preview_lines.iter().zip(a.jsonl.lines()).all(|(shown, kept)| shown == kept)
        && a.preview_lines.len() == (a.case_count + 1).min(MAX_COMMUNITY_BATCH_PREVIEW_LINES);
    if !preview_fine {
        return Some("community_batch_invalid");
    }
    None
}

/// `Some(schema)` when `line` is exactly one JSON object, as `serde_json::from_str::<Value>` would
/// take it, with its `schema` member when that is a string (the last one, when it is given more
/// than once, as the parsed map keeps it); `None` for anything else: not JSON, another kind of
/// value, or anything after it (Wave 39N).
///
/// Nothing is built: every member is read through with `deserialize_any`, as `Value` reads it, so
/// the same text is accepted and refused (string escapes and surrogates, numbers out of range,
/// nesting depth, what follows the value), without a map and its values for every line.
fn json_object_schema(line: &str) -> Option<Option<String>> {
    use serde::Deserializer as _;
    let mut de = serde_json::Deserializer::from_str(line);
    let schema = (&mut de).deserialize_any(line_check::ObjectSchema).ok()?;
    de.end().ok()?;
    Some(schema)
}

/// The visitors of [`json_object_schema`].
mod line_check {
    use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    /// Any JSON value, read through and let go.
    pub(super) struct Skip;

    impl<'de> Deserialize<'de> for Skip {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(SkipVisitor)
        }
    }

    struct SkipVisitor;

    impl<'de> Visitor<'de> for SkipVisitor {
        type Value = Skip;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_bool<E: Error>(self, _: bool) -> Result<Skip, E> {
            Ok(Skip)
        }
        fn visit_i64<E: Error>(self, _: i64) -> Result<Skip, E> {
            Ok(Skip)
        }
        fn visit_u64<E: Error>(self, _: u64) -> Result<Skip, E> {
            Ok(Skip)
        }
        fn visit_f64<E: Error>(self, _: f64) -> Result<Skip, E> {
            Ok(Skip)
        }
        fn visit_str<E: Error>(self, _: &str) -> Result<Skip, E> {
            Ok(Skip)
        }
        fn visit_unit<E: Error>(self) -> Result<Skip, E> {
            Ok(Skip)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Skip, A::Error> {
            while seq.next_element::<Skip>()?.is_some() {}
            Ok(Skip)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Skip, A::Error> {
            while map.next_entry::<Skip, Skip>()?.is_some() {}
            Ok(Skip)
        }
    }

    /// A member's name: whether it is `schema`.
    struct IsSchema(bool);

    impl<'de> Deserialize<'de> for IsSchema {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(IsSchemaVisitor)
        }
    }

    struct IsSchemaVisitor;

    impl<'de> Visitor<'de> for IsSchemaVisitor {
        type Value = IsSchema;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a member name")
        }
        fn visit_str<E: Error>(self, name: &str) -> Result<IsSchema, E> {
            Ok(IsSchema(name == "schema"))
        }
    }

    /// The `schema` member's value: its text when it is a string, else nothing.
    struct Text(Option<String>);

    impl<'de> Deserialize<'de> for Text {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(TextVisitor)
        }
    }

    struct TextVisitor;

    impl<'de> Visitor<'de> for TextVisitor {
        type Value = Text;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_bool<E: Error>(self, _: bool) -> Result<Text, E> {
            Ok(Text(None))
        }
        fn visit_i64<E: Error>(self, _: i64) -> Result<Text, E> {
            Ok(Text(None))
        }
        fn visit_u64<E: Error>(self, _: u64) -> Result<Text, E> {
            Ok(Text(None))
        }
        fn visit_f64<E: Error>(self, _: f64) -> Result<Text, E> {
            Ok(Text(None))
        }
        fn visit_str<E: Error>(self, text: &str) -> Result<Text, E> {
            Ok(Text(Some(text.to_owned())))
        }
        fn visit_unit<E: Error>(self) -> Result<Text, E> {
            Ok(Text(None))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Text, A::Error> {
            SkipVisitor.visit_seq(seq).map(|_| Text(None))
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Text, A::Error> {
            SkipVisitor.visit_map(map).map(|_| Text(None))
        }
    }

    /// One JSON object (anything else is an error), and its `schema` member when that is a string.
    pub(super) struct ObjectSchema;

    impl<'de> Visitor<'de> for ObjectSchema {
        type Value = Option<String>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Option<String>, A::Error> {
            let mut seen_schema = false;
            let mut schema = None;
            while let Some(IsSchema(named)) = map.next_key()? {
                if named {
                    if seen_schema {
                        return Err(Error::duplicate_field("schema"));
                    }
                    seen_schema = true;
                    schema = map.next_value::<Text>()?.0;
                } else {
                    map.next_value::<Skip>()?;
                }
            }
            Ok(schema)
        }
    }
}

/// The digest of exactly what a batch preview was built from: its SHA-256 and its file, each
/// length-prefixed, under a domain tag. A download is served only for this same digest.
pub fn community_batch_review_sha256(a: &CommunityBatchExportArtifact) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"spudguard.community-batch-review.v1\0");
    for part in [a.batch_sha256.as_bytes(), a.jsonl.as_bytes()] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    hex::encode(h.finalize())
}

// ------------------------------------------------------------- quarantine and actions (35G)

pub use spud_response::action_playbooks::{ActionPlaybook, QuarantineToolVerb};
pub use spud_response::allowlist::{AllowedActionHost, HostActionPermission, SiteOperatingMode};
pub use spud_response::network_host::{NetworkHostAuth, NetworkHostConfig, NetworkHostKind};

/// One confined tool call Line 3 made while a machine was quarantined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairTurnView {
    /// Its turn, from 1.
    pub turn: u8,
    /// The verb's code ([`QuarantineToolVerb::code`]).
    pub verb: String,
    /// Its one argument.
    pub target: Option<String>,
    /// Why Line 3 asked for it, in its words (untrusted, redacted again when drawn).
    pub why: String,
    /// Whether it ran; `false`: refused or failed.
    pub ok: bool,
    /// The outcome code.
    pub code: String,
    /// A short, redacted preview of what it read or did.
    pub output_preview: String,
    /// The exact-undo snapshot taken before a repair verb.
    pub undo_snapshot_id: Option<String>,
    /// When (Unix seconds).
    pub at: i64,
}

/// Line 3's bounded inspection or repair of one quarantined machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairSessionView {
    /// Its id.
    pub session_id: String,
    /// The model or agent that ran it, by name.
    pub provider_label: String,
    /// `running`, `completed`, `stopped` or `refused`.
    pub status: String,
    /// Why it stopped, as a code.
    pub stop_code: Option<String>,
    /// Its verdict, in its words.
    pub summary: String,
    /// Why, in its words.
    pub why: String,
    /// Whether it says the machine may be released.
    pub recommend_release: bool,
    /// Every tool call, in order.
    pub turns: Vec<RepairTurnView>,
    /// Every exact-undo snapshot it took.
    pub undo_snapshot_ids: Vec<String>,
}

/// One quarantine lease: a machine held apart by a network host for a bounded time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineLeaseView {
    /// Its id.
    pub lease_id: String,
    /// The case that opened it.
    pub case_id: String,
    /// The machine, as its sensor names it.
    pub host_id: String,
    /// The network host that holds it.
    pub network_host_id: String,
    /// Its kind's code ([`NetworkHostKind::code`]).
    pub provider_kind: String,
    /// The action playbook that opened it.
    pub playbook_id: String,
    /// `live` or `learning` (a dry-run "would act").
    pub mode: String,
    /// `active` (or `quarantined`), `repairing`, `awaiting_release`, `pending_release`,
    /// `pending_reconciliation`, `dry_run`, `released`, `emergency_released` or `expired`.
    pub state: String,
    /// The machine's address, as the allowlist names it.
    pub target_ip: Option<String>,
    /// When it was opened (Unix seconds).
    pub created_at: i64,
    /// When it ends by itself (Unix seconds).
    pub expires_at: i64,
    /// When it was released.
    pub released_at: Option<i64>,
    /// Why it was opened, as a code.
    pub reason_code: String,
    /// Whether only the owner may release it.
    pub require_owner_release: bool,
    /// Line 3's inspection or repair under it.
    pub repair: Option<RepairSessionView>,
}

/// The states in which a lease is confirmed to hold nothing: only these end it (Wave 36A/56C).
/// `failed` means isolation did not succeed and the manager treats it as inactive.
pub const LEASE_ENDED_STATES: [&str; 5] = ["released", "emergency_released", "expired", "dry_run", "failed"];

impl QuarantineLeaseView {
    /// Whether the lease may still hold its machine apart: every state but a confirmed end
    /// ([`LEASE_ENDED_STATES`]), whatever its clock or its release time says. A lease that is
    /// overdue, or whose release is pending or not reconciled, is still held: its Release stays
    /// on the page (Wave 36A, Astra P1 #7). A dry run never holds. `now` is kept for callers.
    pub fn holds(&self, _now: f64) -> bool {
        !LEASE_ENDED_STATES.contains(&self.state.as_str())
    }

    /// Whether the lease is still held past the end of its time.
    pub fn overdue(&self, now: f64) -> bool {
        self.holds(now) && (self.expires_at as f64) <= now
    }
}

/// What the Actions & Quarantine settings are drawn from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineDashboardSnapshot {
    /// The site's operating mode.
    pub operating_mode: SiteOperatingMode,
    /// Whether the emergency stop is on: nothing acts while it is.
    pub emergency_stop: bool,
    /// The circuit breaker: most quarantines opened an hour.
    pub max_quarantines_per_hour: u32,
    /// The network hosts that can quarantine.
    pub network_hosts: Vec<NetworkHostConfig>,
    /// The machines the owner opted in to action (empty by default).
    pub allowlist_hosts: Vec<AllowedActionHost>,
    /// Infrastructure that is never quarantined, whatever the allowlist says.
    pub protected_hosts: Vec<String>,
    /// The action playbooks.
    pub action_playbooks: Vec<ActionPlaybook>,
    /// Leases holding a machine now.
    pub active_leases: Vec<QuarantineLeaseView>,
    /// Leases that ended lately, and dry runs.
    pub recent_leases: Vec<QuarantineLeaseView>,
}

/// The operating mode, the emergency stop, the network hosts, the per-machine allowlist, the
/// action playbooks and the quarantine leases with Line 3's repair (Wave 35G,
/// `allow_quarantine_actions`). Off unless wired. Every method that changes something is called
/// only after a signed-in session of the last 14 days, its CSRF token, the `Origin` check and a
/// live admin unlock, and is written in the audit first. Every method has a default that offers
/// nothing, so a bridge need implement only what it does.
pub trait QuarantineActionsUiBridge: Send + Sync {
    /// Whether it may be used now.
    fn enabled(&self) -> bool {
        false
    }
    /// What the settings are drawn from.
    fn snapshot(&self) -> Result<QuarantineDashboardSnapshot, BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
    /// Switch the site's operating mode.
    fn set_operating_mode(&self, _mode: SiteOperatingMode, _actor: &str) -> Result<(), BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
    /// Turn the emergency stop on (releasing every lease) or off. The released lease ids.
    fn set_emergency_stop(&self, _stop: bool, _actor: &str) -> Result<Vec<String>, BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
    /// Add or replace a network host. The secret, when typed, is kept by the bridge alone.
    fn upsert_network_host(
        &self,
        _host: NetworkHostConfig,
        _secret_plain: Option<&str>,
        _actor: &str,
    ) -> Result<(), BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
    /// Switch a network host on or off.
    fn toggle_network_host(&self, _id: &str, _enabled: bool, _actor: &str) -> Result<(), BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
    /// Try a network host's connection once, changing nothing. An outcome code.
    fn test_network_host(&self, _id: &str, _actor: &str) -> Result<String, BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
    /// Add or replace a machine of the allowlist.
    fn upsert_allowlist_host(&self, _host: AllowedActionHost, _actor: &str) -> Result<(), BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
    /// Switch a machine of the allowlist on or off.
    fn toggle_allowlist_host(&self, _host_id: &str, _enabled: bool, _actor: &str) -> Result<(), BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
    /// Switch an action playbook on or off.
    fn toggle_action_playbook(&self, _playbook_id: &str, _enabled: bool, _actor: &str) -> Result<(), BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
    /// Release a machine from quarantine now.
    fn release_quarantine(&self, _lease_id: &str, _actor: &str) -> Result<(), BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
    /// Restore one of Line 3's repairs from its exact-undo snapshot. An outcome code.
    fn undo_repair(&self, _lease_id: &str, _undo_id: &str, _actor: &str) -> Result<String, BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
    /// Ask Line 3 to inspect, and where the machine's allowlist entry and the playbook allow it
    /// repair, the quarantined machine with its confined verbs.
    fn run_line3_repair(&self, _lease_id: &str, _actor: &str) -> Result<RepairSessionView, BridgeError> {
        Err(BridgeError::not_supported("quarantine_actions_disabled"))
    }
}

/// An id a lease, a repair session or an undo snapshot may have: 1 to 64 of `[a-z0-9_-]`.
pub fn is_action_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

// ------------------------------------------------------------------------------------ the backups

/// What is known about the backups, each member only if it was measured.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackupFacts {
    /// Seconds since the newest backup finished.
    pub newest_backup_age_secs: Option<u64>,
    /// Seconds since the backups were last checked against their digests, and whether they held.
    pub last_verify: Option<(u64, bool)>,
    /// Seconds since a restore was last tried and worked.
    pub restore_tested_age_secs: Option<u64>,
    /// Whether a copy is kept where the machines that are backed up cannot change it.
    pub independent_copy: Option<bool>,
}

/// What checking the backups now gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupVerifyResult {
    /// Whether every backup that was checked held.
    pub ok: bool,
    /// How many were checked.
    pub checked: u32,
    /// How many did not hold.
    pub failed: u32,
    /// Why it could not be done, as a code.
    pub error_code: Option<String>,
}

/// The backups: what is known, and a check now.
pub trait BackupVerifyUiBridge: Send + Sync {
    /// What is known now. `None`: nothing is.
    fn facts(&self) -> Option<BackupFacts>;
    /// Check the backups against their digests now. Reads only.
    fn verify(&self) -> BackupVerifyResult;
}

// ------------------------------------------------------------------------------ the gateway facts

/// What a new sensor is told about the gateway. All of it is public: an address, a port and the
/// pin of a certificate's key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SensorGateway {
    /// An address, or a full DNS name.
    pub host: String,
    /// The port sensors connect to.
    pub port: u16,
    /// `key_sha256` of `gateway` in `spudctl pki status`.
    pub key_sha256: String,
}

// ------------------------------------------------------------- the provider studio (Wave 26C)

/// The four sections of the provider studio on the AI and models page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderGroup {
    /// Signs in with an account at the provider (device code or PKCE), some with a key besides.
    AccountSignIn,
    /// A cloud API with a key.
    CloudApiKey,
    /// A cloud of a region or an enterprise account, with its own fields.
    Enterprise,
    /// A model server on this network, or any OpenAI-compatible address.
    LocalServer,
}

impl ProviderGroup {
    /// In the order the page shows them.
    pub const ALL: [ProviderGroup; 4] = [
        ProviderGroup::AccountSignIn,
        ProviderGroup::CloudApiKey,
        ProviderGroup::Enterprise,
        ProviderGroup::LocalServer,
    ];

    /// The section's id on the page.
    pub const fn id(self) -> &'static str {
        match self {
            ProviderGroup::AccountSignIn => "account-sign-in",
            ProviderGroup::CloudApiKey => "cloud-api-keys",
            ProviderGroup::Enterprise => "enterprise-regional",
            ProviderGroup::LocalServer => "local-servers",
        }
    }

    /// Its heading.
    pub const fn title(self) -> &'static str {
        match self {
            ProviderGroup::AccountSignIn => "Account sign-in",
            ProviderGroup::CloudApiKey => "Cloud API keys",
            ProviderGroup::Enterprise => "Enterprise & regional",
            ProviderGroup::LocalServer => "Local servers",
        }
    }
}

/// Every way a provider can be connected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProviderMethods {
    /// A short code typed at the provider's page (RFC 8628).
    pub device_code: bool,
    /// The browser goes to the provider and back (PKCE).
    pub pkce: bool,
    /// PKCE, with the address the browser came back to pasted here.
    pub pkce_paste: bool,
    /// An API key.
    pub api_key: bool,
    /// A server address on this network.
    pub local_url: bool,
    /// A short-lived token of a service account.
    pub service_account: bool,
}

impl ProviderMethods {
    /// Whether an account sign-in is one of them.
    pub const fn signs_in(&self) -> bool {
        self.device_code || self.pkce || self.pkce_paste
    }
}

/// One field a provider needs besides its key (a region, a team, an account id). Its value is
/// typed by the owner and is never a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderFieldView {
    /// `[a-z_]{1,32}`.
    pub name: String,
    /// Its label.
    pub label: String,
    /// The values it may take, when it is a choice.
    pub options: Vec<String>,
    /// Whether it must be given.
    pub required: bool,
}

/// A sign-in under way at a provider, as the owner is shown it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StudioPending {
    /// Where to go to finish it: an `https://` address at the provider, followed by the owner.
    pub verification_uri: String,
    /// The code to type there (the device code flow).
    pub user_code: Option<String>,
    /// Seconds until the attempt lapses.
    pub expires_in_secs: u64,
    /// The browser comes back to an address that need not load: the owner pastes it here.
    pub paste: bool,
}

/// The models a provider listed, as last read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StudioModels {
    /// Model ids, at most [`MAX_STUDIO_MODELS`].
    pub ids: Vec<String>,
    /// How many the provider listed in all.
    pub total: usize,
    /// The list is older than its five minutes.
    pub stale: bool,
}

/// Model ids drawn per provider, at most.
pub const MAX_STUDIO_MODELS: usize = 24;

/// One provider's tile and drawer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderTile {
    /// Its id: `[a-z0-9-]{1,32}`.
    pub id: String,
    /// Its name.
    pub name: String,
    /// Its section.
    pub group: ProviderGroup,
    /// How it connects.
    pub methods: ProviderMethods,
    /// An account sign-in can start now: an OAuth app is set up for it (OpenRouter needs none).
    pub sign_in_ready: bool,
    /// The owner's own OAuth app (client id and endpoints) is needed before an account sign-in.
    pub needs_oauth_app: bool,
    /// A token or key is held for it now.
    pub connected: bool,
    /// The account's public label, if the provider gave one. Never a token.
    pub account: Option<String>,
    /// Case details leave this network when it answers.
    pub leaves_local_network: bool,
    /// The reasoning efforts it takes (`low`, `medium`, `high`); empty when it takes none.
    pub efforts: Vec<String>,
    /// How to set it up, in one or two sentences.
    pub help: String,
    /// The fields it needs besides a key.
    pub fields: Vec<ProviderFieldView>,
    /// A sign-in under way.
    pub pending: Option<StudioPending>,
    /// Its models as last listed, if they were.
    pub models: Option<StudioModels>,
}

/// What checking a connection gave: an outcome code and what was measured. Nothing the provider
/// said is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StudioVerify {
    /// `verified`, `verified_no_model_list`, `rejected_invalid_key`, `rejected_permission_or_quota`,
    /// `rate_limited` or `unverifiable_until_first_call`.
    pub outcome: String,
    /// How long it took.
    pub latency_ms: Option<u64>,
    /// How many models it listed.
    pub models: Option<usize>,
}

/// A key and the fields typed to check a provider by key. The key is wiped when this is dropped
/// and is never kept by the check.
pub struct StudioKey {
    /// The provider's fields, by name.
    pub fields: Vec<(String, String)>,
    /// The key, if one was typed.
    pub key: Option<Zeroizing<String>>,
}

/// A Vercel team the signed-in account may use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StudioTeam {
    /// Its id.
    pub id: String,
    /// Its name.
    pub name: String,
}

/// Public OAuth app configuration saved from Provider Studio (never holds a client secret).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StudioOAuthApp {
    /// Catalog provider id (e.g. `chatgpt`, `github`, `vercel`, `huggingface`, `orcarouter`,
    /// `gemini`, `grok`) or a custom `[a-z0-9_-]{1,48}` id.
    pub provider: String,
    /// Optional display label (used for custom OAuth / OIDC providers).
    pub label: Option<String>,
    /// `"pkce"` or `"device"`, or `None` for the preset default.
    pub flow: Option<String>,
    /// Public OAuth client id. Never a secret.
    pub client_id: String,
    /// Optional scopes. Presets use their verified defaults when empty.
    pub scopes: Vec<String>,
    /// Optional custom HTTPS authorize URL (PKCE).
    pub authorize_url: Option<String>,
    /// Optional custom HTTPS device authorization URL (Device flow).
    pub device_authorization_url: Option<String>,
    /// Optional custom HTTPS token URL.
    pub token_url: Option<String>,
    /// Optional custom HTTPS OpenAI-compatible API base URL.
    pub api_base: Option<String>,
    /// Optional registered PKCE redirect URI (`http://127.0.0.1:...`, `http://[::1]:...`, or `https://...`).
    pub redirect_uri: Option<String>,
    /// Optional RFC 8707 resource indicator.
    pub resource: Option<String>,
}

/// The 38-provider studio: every provider of the manager's catalog, sign-in at those that take
/// an account, a key or server check for every one, the models each lists, Vercel's teams and the
/// reasoning effort a provider will honour. The bridge holds every token, verifier and key; the
/// console is given none. Reaching a provider is the bridge's own opt-in (off by default).
pub trait ProviderStudioUiBridge: Send + Sync {
    /// Every provider, in catalog order.
    fn tiles(&self) -> Vec<ProviderTile>;
    /// Configured custom OAuth / OIDC providers from `oauth-providers.toml` / `oauth-apps.toml`
    /// that are not one of the 38 fixed catalog tiles.
    fn custom_providers(&self) -> Vec<ProviderTile> {
        Vec::new()
    }
    /// Save a public OAuth app configuration (`client_id`, flow, scopes, optional endpoints /
    /// redirect URI / resource) into `model_keys_dir/oauth-apps.toml` and hot-reload it.
    fn save_app(&self, _app: &StudioOAuthApp) -> Result<(), BridgeError> {
        Err(BridgeError("oauth_save_not_offered"))
    }
    /// Match a returned PKCE callback query string against any pending PKCE session in constant
    /// time, returning only the matching provider id (never a verifier or state).
    fn match_callback(&self, _query: &str) -> Option<String> {
        None
    }
    /// Start an account sign-in (device code, or PKCE with the address pasted back).
    fn begin_sign_in(&self, provider: &str) -> Result<StudioPending, BridgeError>;
    /// Finish a PKCE sign-in with the address the browser came back to.
    fn finish_paste(&self, provider: &str, pasted: &str) -> Result<OAuthPoll, BridgeError>;
    /// Ask whether a device code sign-in finished.
    fn poll(&self, provider: &str) -> Result<OAuthPoll, BridgeError>;
    /// End a sign-in under way, or forget the token held.
    fn cancel(&self, provider: &str) -> Result<(), BridgeError>;
    /// Check a provider: its signed-in session when `key` is `None`, else the key and fields
    /// typed (kept by nothing).
    fn verify(&self, provider: &str, key: Option<&StudioKey>) -> Result<StudioVerify, BridgeError>;
    /// List its models again (a signed-in session).
    fn refresh_models(&self, provider: &str) -> Result<StudioModels, BridgeError>;
    /// The teams of the signed-in Vercel account.
    fn vercel_teams(&self) -> Result<Vec<StudioTeam>, BridgeError>;
    /// The effort a request asking for `wanted` would carry to `provider`: the highest it takes
    /// that is not above `wanted`, else `default` (no effort sent).
    fn clamp_effort(&self, provider: &str, wanted: &str) -> String;
}

/// A reasoning effort word the page takes: `default`, `low`, `medium` or `high`.
pub fn is_effort(word: &str) -> bool {
    matches!(word, "default" | "low" | "medium" | "high")
}

/// A provider id as the studio takes it: `[a-z0-9-]{1,32}`, not starting or ending with `-`.
pub fn is_provider_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

// ---------------------------------------------------------------- black-box spot audit (Wave 26C)

/// What asking for a random black-box spot audit gave: the receipt of the pull it started.
/// Nothing the sensor sent is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotAuditReceipt {
    /// The audit's id.
    pub audit_id: String,
    /// The pull ticket's id.
    pub pull_id: String,
    /// The sensor chosen at random, as the site names it.
    pub machine: String,
    /// When the ticket lapses, in seconds from now.
    pub expires_in_secs: u64,
    /// How many sensors could have been chosen.
    pub eligible: usize,
}

/// The one-press random spot audit of a sensor's black box (Wave 26A's random pick, pull and
/// scan). Off unless the console's settings switch it on (`allow_blackbox_spot_audit`).
///
/// Wave 30A adds, under the same switch: the list of sensors that report a black box, a pull of
/// one named sensor's box, and a bounded read-only search of what pulls brought back. Each has a
/// default that offers nothing (`not_supported`), so a bridge that predates them still builds.
pub trait BlackboxAuditUiBridge: Send + Sync {
    /// Pick a sensor at random from the eligible ones and start its spot audit.
    fn spot_audit(&self) -> Result<SpotAuditReceipt, BridgeError>;

    /// Every sensor that reports a black box, at most [`MAX_BLACKBOX_MACHINES`], with the site's
    /// name for it when it has one.
    fn list_boxes(&self) -> Result<Vec<BlackboxMachine>, BridgeError> {
        Err(BridgeError("not_supported"))
    }

    /// Pull the black box of the one sensor named, over one of [`PULL_WINDOWS_SECS`], and inspect
    /// it as a spot audit is inspected.
    fn pull_device(&self, _req: &BlackboxPullRequest) -> Result<SpotAuditReceipt, BridgeError> {
        Err(BridgeError("not_supported"))
    }

    /// The newest pulls and one page of the records they brought back, read only. The query is
    /// checked again on the bridge's side ([`BlackboxSearchQuery::checked`]).
    fn search_pulled(&self, _query: &BlackboxSearchQuery) -> Result<BlackboxSearchPage, BridgeError> {
        Err(BridgeError("not_supported"))
    }
}

// ------------------------------------------------ black-box pull of one sensor, and search (30A)

/// The windows a pull of one sensor's black box may cover, in seconds: 5, 15, 30 and 60 minutes.
pub const PULL_WINDOWS_SECS: [u64; 4] = [300, 900, 1800, 3600];
/// The sources a pulled record may come from (the black box keeps data-lane records only).
pub const BLACKBOX_SOURCES: [&str; 6] = ["journal", "audit", "fim", "tail", "inventory", "net"];
/// Sensors listed, at most.
pub const MAX_BLACKBOX_MACHINES: usize = 256;
/// Pulls listed as the newest, at most.
pub const MAX_RECENT_PULLS: usize = 20;
/// Records on one page of the search, at most.
pub const MAX_SEARCH_PAGE: usize = 50;
/// The furthest a page of the search may start.
pub const MAX_SEARCH_OFFSET: usize = 2_000;
/// Pulled records looked at by one search, at most: the newest.
pub const MAX_SEARCH_SCAN: usize = 2_000;
/// The longest keyword kept, in characters.
pub const MAX_SEARCH_TEXT: usize = 128;
/// The longest summary of one record, in characters.
pub const MAX_RECORD_SUMMARY: usize = 240;

/// One sensor that reports a black box, as the manager's storage view lists it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlackboxMachine {
    /// Its device id: 64 lower-case hex digits.
    pub device: String,
    /// The site's name for it, when it has one.
    pub label: Option<String>,
    /// MiB used.
    pub used_mib: Option<u64>,
    /// MiB the recorder may use.
    pub cap_mib: Option<u64>,
    /// The recorder's own state word.
    pub state: Option<String>,
    /// A pull of it is waiting.
    pub pending_pull: bool,
}

/// A pull of one named sensor's black box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlackboxPullRequest {
    /// The sensor: 64 lower-case hex digits.
    pub device: String,
    /// The window pulled, ending now: one of [`PULL_WINDOWS_SECS`].
    pub window_secs: u64,
}

/// One pull, as the manager's pull and audit tables keep it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlackboxPullSummary {
    /// Its id (`pull-...`).
    pub pull_id: String,
    /// The sensor's device id.
    pub device: String,
    /// The site's name for it.
    pub label: Option<String>,
    /// `pending`, `completed`, `refused` or `expired`.
    pub state: String,
    /// The sensor's or the manager's code for how it ended.
    pub reason: Option<String>,
    /// Records the sensor sent.
    pub shipped_records: u64,
    /// Bytes the sensor sent.
    pub shipped_bytes: u64,
    /// When it was asked for, in ms since 1970.
    pub created_ms: u64,
    /// When it last changed, in ms since 1970.
    pub updated_ms: u64,
    /// The inspection's status, when the pull is an inspection's.
    pub audit_status: Option<String>,
    /// Whether the inspected recording's hash chain was whole.
    pub chain_ok: Option<bool>,
    /// The inspection's findings.
    pub findings_count: Option<u64>,
}

/// What to look for among the pulled records. Every field is optional but the page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlackboxSearchQuery {
    /// Only this sensor: 64 lower-case hex digits.
    pub device: Option<String>,
    /// Only this pull.
    pub pull_id: Option<String>,
    /// Only records from this source ([`BLACKBOX_SOURCES`]).
    pub source: Option<String>,
    /// A keyword, matched without regard to case.
    pub q: Option<String>,
    /// Records on the page: 1 to [`MAX_SEARCH_PAGE`].
    pub limit: usize,
    /// The first record of the page: 0 to [`MAX_SEARCH_OFFSET`].
    pub offset: usize,
}

impl Default for BlackboxSearchQuery {
    fn default() -> Self {
        Self { device: None, pull_id: None, source: None, q: None, limit: MAX_SEARCH_PAGE, offset: 0 }
    }
}

/// A pull id as the manager writes it: `pull-` and 1 to 64 letters, digits, `-` or `_`.
pub fn is_pull_id(id: &str) -> bool {
    id.strip_prefix("pull-").is_some_and(|rest| {
        (1..=64).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// A keyword as the search takes it: no control character, trimmed, at most
/// [`MAX_SEARCH_TEXT`] characters. `None` when nothing is left.
pub fn search_text(raw: &str) -> Option<String> {
    let kept: String = raw.chars().filter(|c| !c.is_control()).collect();
    let cut: String = kept.trim().chars().take(MAX_SEARCH_TEXT).collect();
    let cut = cut.trim().to_owned();
    (!cut.is_empty()).then_some(cut)
}

impl BlackboxSearchQuery {
    /// The query as both sides take it: a device of 64 lower-case hex digits
    /// (else `bad_device`), a pull id of [`is_pull_id`] (else `bad_pull_id`), a source of
    /// [`BLACKBOX_SOURCES`] (else `bad_source`), the keyword cleaned by [`search_text`], the page
    /// clamped to 1..=[`MAX_SEARCH_PAGE`] and its start to at most [`MAX_SEARCH_OFFSET`]. An
    /// empty field is no filter.
    pub fn checked(&self) -> Result<Self, BridgeError> {
        let given = |v: &Option<String>| v.as_deref().filter(|s| !s.is_empty()).map(str::to_owned);
        let device = given(&self.device);
        if device.as_deref().is_some_and(|d| !crate::validate::is_sha256_hex(d)) {
            return Err(BridgeError("bad_device"));
        }
        let pull_id = given(&self.pull_id);
        if pull_id.as_deref().is_some_and(|p| !is_pull_id(p)) {
            return Err(BridgeError("bad_pull_id"));
        }
        let source = given(&self.source);
        if source.as_deref().is_some_and(|s| !BLACKBOX_SOURCES.contains(&s)) {
            return Err(BridgeError("bad_source"));
        }
        Ok(Self {
            device,
            pull_id,
            source,
            q: self.q.as_deref().and_then(search_text),
            limit: self.limit.clamp(1, MAX_SEARCH_PAGE),
            offset: self.offset.min(MAX_SEARCH_OFFSET),
        })
    }
}

/// One pulled record, as the search shows it: never the record itself, only the names of what
/// it is and a short summary of known, harmless fields, with anything like a credential
/// replaced by `[redacted]`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlackboxRecordRow {
    /// The stored record's id.
    pub id: i64,
    /// When the manager stored it, in ms since 1970 (its own clock).
    pub received_ms: u64,
    /// The sensor's device id.
    pub device: String,
    /// The site's name for it.
    pub label: Option<String>,
    /// The pull that brought it.
    pub pull_id: String,
    /// The id of the event the sensor recorded.
    pub original_event_id: String,
    /// Where on the sensor it came from ([`BLACKBOX_SOURCES`]).
    pub source: String,
    /// Its kind, as the sensor named it.
    pub kind: String,
    /// At most [`MAX_RECORD_SUMMARY`] characters.
    pub summary: String,
}

/// The newest pulls and one page of what they brought back.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlackboxSearchPage {
    /// Every sensor that reports a black box.
    pub machines: Vec<BlackboxMachine>,
    /// The newest pulls, at most [`MAX_RECENT_PULLS`].
    pub recent_pulls: Vec<BlackboxPullSummary>,
    /// The page of matching records.
    pub rows: Vec<BlackboxRecordRow>,
    /// Records looked at.
    pub total_scanned: usize,
    /// Records of those that matched.
    pub total_matched: usize,
    /// More than [`MAX_SEARCH_SCAN`] records could have been looked at: the oldest were not.
    pub scan_capped: bool,
    /// More matching records follow this page.
    pub has_more: bool,
}

// -------------------------------------------------------------------------------------- the whole

/// Authorized persistence only. No installer, service manager or sensor access.
pub trait HostResourcesUiBridge: Send + Sync {
    fn save(&self, revision: &str, edit: crate::resources::ResourceEdit) -> Result<(), BridgeError>;
}

// ------------------------------------------------------------- line 3's auto-decide (Wave 33)

/// Longest Line 3 may take to decide one case asked from the console: inside the console's time
/// for that request ([`crate::server::LINE3_REQUEST_SECONDS`], 18 seconds), itself inside the
/// listener's 20 seconds, so the answer lands on the page that asked, and never longer than the
/// 60 seconds a model or an agent is given at most. 12 seconds until Wave 33 pass 2 (too short for
/// an agent asking a model in the cloud), 27 seconds in pass 2 (past the listener's 20).
pub const LINE3_DECIDE_SECONDS: u64 = 17;
const _: () = assert!(LINE3_DECIDE_SECONDS < crate::server::LINE3_REQUEST_SECONDS && LINE3_DECIDE_SECONDS <= 60);
/// Longest summary a decision carries, in characters.
pub const LINE3_SUMMARY_CHARS: usize = 160;

/// What Line 3 made of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line3Disposition {
    /// Routine: expected activity.
    Routine,
    /// Worth a look.
    WorthALook,
    /// Suspicious.
    Suspicious,
    /// It could not tell: nothing is recorded.
    CannotTell,
}

/// Line 3's triage of one case: advice for the owner, recorded as a label and never acted on.
#[derive(Clone, Debug, PartialEq)]
pub struct Line3AutoDecision {
    /// What it made of the case.
    pub disposition: Line3Disposition,
    /// How sure it says it is, as a code (`low`, `medium`, `high`).
    pub confidence: String,
    /// The model or agent that decided, by its name.
    pub model: String,
    /// Its words, already credential-redacted and bounded by the bridge; untrusted, redacted and
    /// bounded again by the console.
    pub summary: String,
    /// When (Unix seconds).
    pub decided_at: f64,
}

/// Line 3 asked about one case from the console (`allow_line3_auto_decide`). The bridge reads the
/// case and its evidence read-only and asks the site's Line 3 (its model, or its external agent)
/// once, within [`LINE3_DECIDE_SECONDS`]. It changes nothing: what it answers is recorded by the
/// console in the answer inbox as an advisory ruling (`counted = 0`), never as an approval, and no
/// containment, block, firewall change or process kill can follow from it.
pub trait Line3AutoDecideUiBridge: Send + Sync {
    /// Whether it may be asked now.
    fn enabled(&self) -> bool {
        false
    }
    /// The name of the model or agent it asks, for the button's caption.
    fn model_label(&self) -> Option<String> {
        None
    }
    /// Ask about `case_id`.
    fn decide_case(&self, _case_id: &str, _now: f64) -> Result<Line3AutoDecision, BridgeError> {
        Err(BridgeError::not_supported("line3_auto_decide_disabled"))
    }
}

/// Everything the program that runs the console may wire. `Default` wires nothing.
#[derive(Clone, Default)]
pub struct UiBridges {
    /// Optional veto when a running manager has changed its site since this
    /// console started. This check cannot enable a bridge.
    pub site_current: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// Sign-in at model providers.
    pub oauth: Option<Arc<dyn OAuthUiBridge>>,
    /// Line 3's target and the test of an external agent.
    pub agent_link: Option<Arc<dyn AgentLinkUiBridge>>,
    /// A test notification.
    pub notify_test: Option<Arc<dyn NotifyTestUiBridge>>,
    /// A case as one document.
    pub case_export: Option<Arc<dyn CaseExportUiBridge>>,
    /// The backups.
    pub backup_verify: Option<Arc<dyn BackupVerifyUiBridge>>,
    /// The 38-provider studio (Wave 26C).
    pub studio: Option<Arc<dyn ProviderStudioUiBridge>>,
    /// The random black-box spot audit (Wave 26C, `allow_blackbox_spot_audit`).
    pub blackbox_audit: Option<Arc<dyn BlackboxAuditUiBridge>>,
    /// Saves an operator's plan only when both policy switches are enabled.
    pub host_resources: Option<Arc<dyn HostResourcesUiBridge>>,
    /// Line 3 asked about one case from Needs you or a case page (Wave 33,
    /// `allow_line3_auto_decide`): advisory triage, recorded and never acted on.
    pub line3_auto_decide: Option<Arc<dyn Line3AutoDecideUiBridge>>,
    /// The operating mode, the emergency stop, the network hosts, the allowlist, the action
    /// playbooks and the quarantine leases (Wave 35G, `allow_quarantine_actions`).
    pub quarantine_actions: Option<Arc<dyn QuarantineActionsUiBridge>>,
    /// What a new sensor is told about the gateway.
    pub sensor_gateway: Option<SensorGateway>,
    /// Where an applied playbook pack is kept (`playbook-<sha256>.toml`, owner-only). Set only
    /// when both the console and the manager's site allow playbook packs; without it a pack is
    /// not kept and not applied. The folder of model keys is never used in its place.
    pub playbooks_dir: Option<PathBuf>,
    /// Where an external agent's secret for line 3 is kept (`line3-<sha256>.key`, owner-only).
    /// Set only when both the console names the folder of model keys and the manager's site
    /// allows the line 3 agent, and that folder is the site's own; cleared with every other
    /// bridge when the manager's site changes. Without it no secret is kept or read.
    pub line3_secrets_dir: Option<PathBuf>,
    /// The offline demo: every part is drawn from [`demo`] with nothing to press.
    pub preview: bool,
}

impl UiBridges {
    /// Clear this request's copy before dispatch if the manager changed site.
    pub(crate) fn recheck_site(&mut self) {
        if self.site_current.as_ref().is_some_and(|current| !current()) {
            *self = Self::default();
        }
    }
}

impl std::fmt::Debug for UiBridges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UiBridges")
            .field("oauth", &self.oauth.is_some())
            .field("agent_link", &self.agent_link.is_some())
            .field("notify_test", &self.notify_test.is_some())
            .field("case_export", &self.case_export.is_some())
            .field("backup_verify", &self.backup_verify.is_some())
            .field("studio", &self.studio.is_some())
            .field("blackbox_audit", &self.blackbox_audit.is_some())
            .field("host_resources", &self.host_resources.is_some())
            .field("line3_auto_decide", &self.line3_auto_decide.is_some())
            .field("quarantine_actions", &self.quarantine_actions.is_some())
            .field("sensor_gateway", &self.sensor_gateway.is_some())
            .field("playbooks_dir", &self.playbooks_dir.is_some())
            .field("line3_secrets_dir", &self.line3_secrets_dir.is_some())
            .field("preview", &self.preview)
            .finish()
    }
}

/// Text a bridge gave, made safe to show as a label: at most 64 characters, no control and no
/// character that hides or reorders text. `None` for what is empty then.
pub fn label(text: &str) -> Option<String> {
    let clean = crate::validate::clean_text(text.trim(), 64);
    (!clean.is_empty()).then_some(clean)
}

/// A code a bridge gave, or `fallback` for what is no code.
pub fn code_or(code: Option<&str>, fallback: &'static str) -> String {
    code.filter(|c| crate::validate::is_code(c)).unwrap_or(fallback).to_owned()
}

/// The made-up bridges of the offline demo. They connect to nothing, keep nothing and say the
/// same thing every time.
pub mod demo {
    use super::*;

    /// Every bridge, as the demo wires them.
    pub fn bridges() -> UiBridges {
        UiBridges {
            site_current: None,
            oauth: Some(Arc::new(Providers)),
            agent_link: Some(Arc::new(Agent)),
            notify_test: Some(Arc::new(Notify)),
            case_export: Some(Arc::new(Export)),
            backup_verify: Some(Arc::new(Backups)),
            studio: Some(Arc::new(Studio)),
            host_resources: None,
            blackbox_audit: Some(Arc::new(SpotAudit)),
            line3_auto_decide: None,
            quarantine_actions: Some(Arc::new(crate::demo::DemoQuarantineBridge::new())),
            sensor_gateway: Some(SensorGateway {
                host: "gateway.example.test".to_owned(),
                port: 8443,
                key_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            }),
            playbooks_dir: None,
            line3_secrets_dir: None,
            preview: true,
        }
    }

    struct Providers;

    impl OAuthUiBridge for Providers {
        fn providers(&self) -> Vec<OAuthProvider> {
            let provider = |id: &str, name: &str, flow, connected: bool, account: Option<&str>| OAuthProvider {
                id: id.to_owned(),
                name: name.to_owned(),
                flow,
                connected,
                account: account.map(str::to_owned),
                pending: None,
            };
            vec![
                provider("openrouter", "OpenRouter", OAuthFlow::Pkce, true, Some("sample account")),
                provider("github", "GitHub Models", OAuthFlow::Device, false, None),
                provider("lab_gateway", "Lab gateway (oauth-providers.toml)", OAuthFlow::Pkce, false, None),
            ]
        }
        fn start(&self, _provider: &str) -> Result<OAuthPending, BridgeError> {
            Err(BridgeError("sample_data"))
        }
        fn poll(&self, _provider: &str) -> Result<OAuthPoll, BridgeError> {
            Err(BridgeError("sample_data"))
        }
        fn disconnect(&self, _provider: &str) -> Result<(), BridgeError> {
            Err(BridgeError("sample_data"))
        }
    }

    struct Agent;

    impl AgentLinkUiBridge for Agent {
        fn current(&self) -> Option<Line3Target> {
            Some(Line3Target::SecondModel)
        }
        fn test(&self, _probe: &AgentLinkProbe) -> AgentLinkResult {
            AgentLinkResult {
                reachable: false,
                status: None,
                latency_ms: 0,
                error_code: Some("sample_data".to_owned()),
            }
        }
    }

    struct Notify;

    impl NotifyTestUiBridge for Notify {
        fn send_test(&self) -> NotifyTestResult {
            NotifyTestResult { accepted: false, provider: None, error_code: Some("sample_data".to_owned()) }
        }
    }

    struct Export;

    impl CaseExportUiBridge for Export {
        fn export(&self, case_id: &str) -> Result<Option<CaseExport>, BridgeError> {
            if !crate::answers::is_case_id(case_id) {
                return Ok(None);
            }
            Ok(Some(CaseExport {
                document: serde_json::json!({
                    "schema": "spudguard.case-export.v1",
                    "sample_data": true,
                    "case": {
                        "id": case_id,
                        "title": "Sign-in from a new address (sample)",
                        "severity": "medium",
                        "state": "needs_review",
                        "machine": "host1",
                    },
                    "timeline": [
                        { "at": "2026-01-01T07:02:00Z", "what": "First event" },
                        { "at": "2026-01-01T07:03:10Z", "what": "Line 2 called it worth a look" },
                    ],
                    "review": { "line": 2, "verdict": "worth_a_look" },
                    "redactions": ["addresses", "account names"],
                }),
            }))
        }
        fn export_community_case(&self, req: &CommunityExportRequest) -> Result<CommunityExportArtifact, BridgeError> {
            crate::demo::community_artifact(req)
        }
        fn community_export_enabled(&self) -> bool {
            true
        }
        fn export_community_batch(
            &self,
            req: &CommunityBatchExportRequest,
        ) -> Result<CommunityBatchExportArtifact, BridgeError> {
            crate::demo::community_batch_artifact(req)
        }
    }

    struct Backups;

    impl BackupVerifyUiBridge for Backups {
        fn facts(&self) -> Option<BackupFacts> {
            Some(BackupFacts {
                newest_backup_age_secs: Some(6 * 3600),
                last_verify: Some((2 * 86_400, true)),
                restore_tested_age_secs: None,
                independent_copy: Some(true),
            })
        }
        fn verify(&self) -> BackupVerifyResult {
            BackupVerifyResult { ok: false, checked: 0, failed: 0, error_code: Some("sample_data".to_owned()) }
        }
    }

    /// The studio of the demo: all 38 providers in made-up states (one signed in with its
    /// models listed, one device sign-in under way, one PKCE sign-in waiting for its pasted
    /// address, one local server checked), and nothing to reach.
    pub struct Studio;

    impl ProviderStudioUiBridge for Studio {
        fn tiles(&self) -> Vec<ProviderTile> {
            super::catalog::PROVIDERS
                .iter()
                .map(|(id, name, group, methods, reasons, fields)| {
                    let sample = |ids: &[&str], stale| StudioModels {
                        ids: ids.iter().map(|i| (*i).to_owned()).collect(),
                        total: ids.len(),
                        stale,
                    };
                    let (connected, account, pending, models) = match *id {
                        "openrouter" => (
                            true,
                            Some("sample account"),
                            None,
                            Some(sample(
                                &["sample/router-small", "sample/router-large", "sample/reasoner-mini"],
                                false,
                            )),
                        ),
                        "github" => (
                            false,
                            None,
                            Some(StudioPending {
                                verification_uri: "https://github.com/login/device".to_owned(),
                                user_code: Some("WDJB-MJHT".to_owned()),
                                expires_in_secs: 840,
                                paste: false,
                            }),
                            None,
                        ),
                        "vercel" => {
                            (true, Some("sample team owner"), None, Some(sample(&["sample/gateway-fast"], true)))
                        }
                        "ollama" => (true, None, None, Some(sample(&["sample-local:8b", "sample-local:70b"], false))),
                        _ => (false, None, None, None),
                    };
                    let ready = matches!(*id, "openrouter" | "github" | "vercel" | "huggingface");
                    ProviderTile {
                        id: (*id).to_owned(),
                        name: (*name).to_owned(),
                        group: *group,
                        methods: *methods,
                        sign_in_ready: methods.signs_in() && ready,
                        needs_oauth_app: methods.signs_in() && *id != "openrouter",
                        connected,
                        account: account.map(str::to_owned),
                        leaves_local_network: *group != ProviderGroup::LocalServer,
                        efforts: if *reasons {
                            vec!["low".to_owned(), "medium".to_owned(), "high".to_owned()]
                        } else {
                            Vec::new()
                        },
                        help: match group {
                            ProviderGroup::AccountSignIn => {
                                "Sign in with your own account. The manager keeps the token; this page never sees it."
                            }
                            ProviderGroup::CloudApiKey => "Use an API key from your account at this provider.",
                            ProviderGroup::Enterprise => {
                                "Choose the region or account it runs in, then use a key issued there."
                            }
                            ProviderGroup::LocalServer => {
                                "Give the address of a model server on this network. A key is optional."
                            }
                        }
                        .to_owned(),
                        fields: fields.iter().map(|f| super::catalog::field(f)).collect(),
                        pending,
                        models,
                    }
                })
                .collect()
        }
        fn begin_sign_in(&self, _provider: &str) -> Result<StudioPending, BridgeError> {
            Err(BridgeError("sample_data"))
        }
        fn finish_paste(&self, _provider: &str, _pasted: &str) -> Result<OAuthPoll, BridgeError> {
            Err(BridgeError("sample_data"))
        }
        fn poll(&self, _provider: &str) -> Result<OAuthPoll, BridgeError> {
            Err(BridgeError("sample_data"))
        }
        fn cancel(&self, _provider: &str) -> Result<(), BridgeError> {
            Err(BridgeError("sample_data"))
        }
        fn verify(&self, _provider: &str, _key: Option<&StudioKey>) -> Result<StudioVerify, BridgeError> {
            Err(BridgeError("sample_data"))
        }
        fn refresh_models(&self, _provider: &str) -> Result<StudioModels, BridgeError> {
            Err(BridgeError("sample_data"))
        }
        fn vercel_teams(&self) -> Result<Vec<StudioTeam>, BridgeError> {
            Ok(vec![
                StudioTeam { id: "team_sample1".to_owned(), name: "Sample home lab".to_owned() },
                StudioTeam { id: "team_sample2".to_owned(), name: "Sample family".to_owned() },
            ])
        }
        fn clamp_effort(&self, provider: &str, wanted: &str) -> String {
            let takes = super::catalog::PROVIDERS.iter().find(|p| p.0 == provider).is_some_and(|p| p.4);
            if takes && is_effort(wanted) { wanted.to_owned() } else { "default".to_owned() }
        }
    }

    struct SpotAudit;

    impl BlackboxAuditUiBridge for SpotAudit {
        fn spot_audit(&self) -> Result<SpotAuditReceipt, BridgeError> {
            Err(BridgeError("sample_data"))
        }
    }
}

/// The 38 providers of the demo, as the manager's catalog names them (`spud_ai::provider_catalog`):
/// id, name, section, methods, reasoning, and the fields besides a key. A made-up state is laid
/// over them in [`demo`]; nothing is reached.
pub mod catalog {
    use super::{ProviderGroup, ProviderGroup::*, ProviderMethods};

    const fn m(
        device_code: bool,
        pkce: bool,
        api_key: bool,
        local_url: bool,
        service_account: bool,
    ) -> ProviderMethods {
        ProviderMethods { device_code, pkce, pkce_paste: pkce, api_key, local_url, service_account }
    }
    const DEVICE: ProviderMethods = m(true, false, false, false, false);
    const PKCE_DEVICE: ProviderMethods = m(true, true, false, false, false);
    const PKCE_DEVICE_KEY: ProviderMethods = m(true, true, true, false, false);
    const PKCE_KEY: ProviderMethods = m(false, true, true, false, false);
    const KEY: ProviderMethods = m(false, false, true, false, false);
    const LOCAL: ProviderMethods = m(false, false, true, true, false);
    const VERTEX: ProviderMethods = m(false, false, true, false, true);

    /// One entry: id, name, section, methods, takes a reasoning effort, the fields besides a key
    /// (`name:Label:option|option` for a choice, `name:Label` for text; `!` first when required).
    pub type Entry = (&'static str, &'static str, ProviderGroup, ProviderMethods, bool, &'static [&'static str]);

    /// Every provider, in the catalog's order.
    pub const PROVIDERS: [Entry; 38] = [
        ("openrouter", "OpenRouter", AccountSignIn, PKCE_KEY, true, &[]),
        ("github", "GitHub Models", AccountSignIn, DEVICE, false, &[]),
        ("vercel", "Vercel AI Gateway", AccountSignIn, PKCE_DEVICE_KEY, true, &["team:Team ID"]),
        ("huggingface", "Hugging Face", AccountSignIn, PKCE_DEVICE_KEY, false, &[]),
        ("orcarouter", "OrcaRouter", AccountSignIn, PKCE_DEVICE_KEY, false, &[]),
        ("chatgpt", "ChatGPT / OpenAI Account", AccountSignIn, PKCE_DEVICE, true, &[]),
        ("grok", "Grok / xAI Account", AccountSignIn, PKCE_DEVICE, true, &[]),
        ("openai", "OpenAI", CloudApiKey, KEY, true, &[]),
        ("anthropic", "Anthropic", CloudApiKey, KEY, false, &[]),
        ("gemini", "Google Gemini", CloudApiKey, PKCE_DEVICE_KEY, false, &[]),
        ("xai", "xAI", CloudApiKey, KEY, true, &[]),
        ("deepseek", "DeepSeek", CloudApiKey, KEY, false, &[]),
        ("gateway", "AI Gateway", CloudApiKey, KEY, true, &[]),
        ("mistral", "Mistral", CloudApiKey, KEY, false, &[]),
        ("groq", "Groq", CloudApiKey, KEY, false, &[]),
        ("together", "Together AI", CloudApiKey, KEY, false, &[]),
        ("fireworks", "Fireworks AI", CloudApiKey, KEY, false, &[]),
        ("deepinfra", "DeepInfra", CloudApiKey, KEY, false, &[]),
        ("baseten", "Baseten", CloudApiKey, KEY, false, &[]),
        ("cerebras", "Cerebras", CloudApiKey, KEY, false, &[]),
        ("nvidia", "NVIDIA NIM", CloudApiKey, KEY, false, &[]),
        ("nous", "Nous Portal", CloudApiKey, KEY, false, &[]),
        ("opencode", "OpenCode Zen", CloudApiKey, KEY, false, &[]),
        ("opencode-go", "OpenCode Go", CloudApiKey, KEY, false, &[]),
        ("zai", "Z.ai", CloudApiKey, KEY, false, &[]),
        ("minimax", "MiniMax", CloudApiKey, KEY, false, &[]),
        (
            "qwen",
            "Qwen",
            Enterprise,
            KEY,
            false,
            &["!endpoint:Region endpoint:dashscope-intl.aliyuncs.com|dashscope.aliyuncs.com"],
        ),
        ("kimi", "Kimi", Enterprise, KEY, false, &["!host:Region endpoint:api.moonshot.ai|api.moonshot.cn"]),
        ("bedrock", "AWS Bedrock", Enterprise, KEY, false, &["!region:AWS region"]),
        ("azure", "Azure OpenAI", Enterprise, KEY, false, &["!resource:Resource name"]),
        ("cloudflare", "Cloudflare Workers AI", Enterprise, KEY, false, &["!account:Account ID"]),
        ("vertex", "Vertex AI", Enterprise, VERTEX, false, &["!project:Project ID", "!location:Location"]),
        (
            "ollama",
            "Ollama",
            LocalServer,
            LOCAL,
            true,
            &["base_url:Server base URL", "context_window_override:Context window in tokens"],
        ),
        (
            "lmstudio",
            "LM Studio",
            LocalServer,
            LOCAL,
            true,
            &["base_url:Server base URL", "context_window_override:Context window in tokens"],
        ),
        (
            "llamacpp",
            "llama.cpp",
            LocalServer,
            LOCAL,
            false,
            &["base_url:Server base URL", "context_window_override:Context window in tokens"],
        ),
        (
            "vllm",
            "vLLM",
            LocalServer,
            LOCAL,
            false,
            &["base_url:Server base URL", "context_window_override:Context window in tokens"],
        ),
        (
            "litellm",
            "LiteLLM",
            LocalServer,
            LOCAL,
            false,
            &["base_url:Server base URL", "context_window_override:Context window in tokens"],
        ),
        (
            "custom",
            "Custom",
            LocalServer,
            LOCAL,
            false,
            &["!base_url:Server base URL", "context_window_override:Context window in tokens"],
        ),
    ];

    /// A field of [`PROVIDERS`] as the page draws it.
    pub fn field(spec: &str) -> super::ProviderFieldView {
        let (required, spec) = match spec.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, spec),
        };
        let mut parts = spec.splitn(3, ':');
        let name = parts.next().unwrap_or_default().to_owned();
        let label = parts.next().unwrap_or_default().to_owned();
        let options = parts.next().map(|o| o.split('|').map(str::to_owned).collect()).unwrap_or_default();
        super::ProviderFieldView { name, label, options, required }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wave 39J (Astra R7 P1 #4): leaks are built while the test runs, so the source holds no
    /// address, secret or home folder; addresses are of the documentation ranges (RFC 5737, 3849).
    fn leaks() -> Vec<(&'static str, String)> {
        let v4 = |a: u8, b: u8, c: u8, d: u8| format!("{a}.{b}.{c}.{d}");
        let home = ["/ho", "me/"].concat();
        vec![
            ("public ipv4", format!("talked to {} on 443/tcp", v4(203, 0, 113, 42))),
            ("documentation ipv4", format!("from {}:22", v4(198, 51, 100, 7))),
            ("private ipv4", format!("seen at {}", v4(10, 1, 0, 7))),
            ("shared ipv4", format!("seen at {}", v4(100, 64, 0, 9))),
            ("loopback ipv4", format!("bound {}", v4(127, 0, 0, 1))),
            ("ipv4 in a word", format!("addr{}x", v4(192, 0, 2, 33))),
            ("ipv6", format!("peer {}", ["2001", "db8::9"].join(":"))),
            ("link-local ipv6", format!("via {}", ["fe80", ":1%eth0"].join(":"))),
            ("labelled ipv6", format!("src:{}", ["2001", "db8::1"].join(":"))),
            ("bracketed ipv6", format!("[{}]:443", ["2001", "db8::10"].join(":"))),
            ("internal host", ["db01", "internal"].join(".")),
            ("local host", ["box", "local"].join(".")),
            ("lan host", ["node", "lan"].join(".")),
            ("tailnet host", ["host", "ts", "net"].join(".")),
            ("a pseudonym that is part of a lan name", format!("{}.lan", ["host", "a1b2c3d4"].join("-"))),
            ("password", ["pass", "word=", "Synthetic", "Value9"].concat()),
            ("token", ["tok", "en: ", "abc123def456"].concat()),
            ("cookie", ["coo", "kie=", "abcdef0123"].concat()),
            ("password flag", ["--pass", "word ", "mysecret"].concat()),
            ("token flag", ["--to", "ken ", "abc123"].concat()),
            ("api key flag", ["--api", "-key ", "abc123"].concat()),
            ("secret flag", ["--sec", "ret \"a b\""].concat()),
            ("user flag", ["curl -u ", "admin:", "hunter2"].concat()),
            ("bearer", ["Authorization: Bear", "er ", "abcdefghijklmnop0123"].concat()),
            ("forge token", ["ghp_", "abcdefghijklmnop", "0123456789"].concat()),
            ("pem", ["-----BEGIN ", "OPENSSH PRIVATE KEY-----\nAAAA\n-----END ", "OPENSSH PRIVATE KEY-----"].concat()),
            ("url login", ["hxxps://", "admin:", "pw@", "example.com/x"].concat()),
            ("email", ["ops", "example.test"].join("@")),
            ("escaped email", ["mail ops", "\\u0040", "example.test"].concat()),
            ("mac", ["aa", "bb", "cc", "dd", "ee", "0f"].join(":")),
            ("home folder", format!("{home}casey/notes.txt")),
            ("pseudonym as a home folder", format!("{home}{}/x", ["user", "a1b2c3d4"].join("-"))),
            ("mac home folder", ["/Us", "ers/casey/x"].concat()),
            ("windows home folder", ["C:\\Us", "ers\\casey\\x"].concat()),
            ("escaped windows home folder", ["C:\\\\Us", "ers\\\\casey"].concat()),
            ("root folder", ["/ro", "ot/.ssh/authorized_keys"].concat()),
        ]
    }

    /// What a bundle is made of, as the scrub writes it: pseudonyms, markers, digests, schema
    /// names, key names (`"credentials": 2` is a count) and a version.
    fn clean_texts() -> Vec<String> {
        let digest = "ab".repeat(32);
        let json = format!(
            "{{\n  \"schema\": \"spudguard.community-case.v1\",\n  \"spudguard_version\": \"1.0.0\",\n  \"case_pseudonym\": \"case-1a2b3c4d\",\n  \"host_pseudonym\": \"host-a1b2c3d4\",\n  \"case_date_utc\": \"2026-01-01\",\n  \"line3_why\": \"host-a1b2c3d4 ran \\\"password=<secret-redacted>\\\" as user-3c4d5e6f from ip-11223344 and <ip-redacted>; read /home/<user-redacted>/... and /home/[REDACTED-USER]/...; mailed <email-redacted>; card <mac-redacted>; on <private-domain-redacted> and <site-term-redacted>.invalid; key <key-redacted>; link hxxps://<secret-redacted>@example.com/x; listens on localhost; at <time-redacted>\",\n  \"summary_lines\": [\"token: <secret-redacted>\", \"--password <secret-redacted>\", \"C:\\\\Users\\\\<user-redacted>\\\\...\", \"site-redacted.invalid and example.invalid\", \"<hex-redacted>\"],\n  \"redaction_counts\": {{\n    \"ip_addresses\": 3,\n    \"credentials\": 2,\n    \"total\": 5\n  }},\n  \"bundle_sha256\": \"{digest}\"\n}}"
        );
        let markdown = format!(
            "### SpudGuard community learning case\n\n| Field | Value |\n| --- | --- |\n| Case | `case-1a2b3c4d` |\n| Host | `host-a1b2c3d4` |\n| SpudGuard version | `1.0.0` |\n| Bundle SHA-256 | `{digest}` |\n\n| What | Count |\n| --- | ---: |\n| Credentials | 2 |\n\n- [ ] No credentials, tokens, keys or user paths remain\n\n```json\n{json}\n```\n"
        );
        let header = format!(
            "{{\"schema\":\"spudguard.community-case-batch.v1\",\"case_schema\":\"spudguard.community-case.v1\",\"case_count\":1,\"skipped_leak_count\":0,\"filter\":\"all\",\"exported_day_utc\":\"2026-01-01\",\"scrub_totals\":{{\"secrets_and_keys\":2,\"credentials\":0,\"total\":2}},\"redactions_summary\":\"2 value(s) replaced across 1 case(s)\",\"batch_sha256\":\"{digest}\",\"evidence_digest\":\"{digest}\"}}"
        );
        let line = "{\"schema\":\"spudguard.community-case.v1\",\"case_pseudonym\":\"case-0a0b0c0d\",\"host_pseudonym\":\"host-a1b2c3d4\",\"summary_lines\":[\"host-a1b2c3d4 added sample-updater.timer for user-3c4d5e6f\",\"Read /home/<user-redacted>/... and talked to <ip-redacted> on 443/tcp\"],\"redaction_counts\":{\"credentials\":1}}".to_owned();
        vec![json, markdown, header, line]
    }

    /// `leak` as it stands inside a JSON string: escaped, without the quotes around it. A leak
    /// that is itself a JSON escape (`\u0040`) goes in as it is.
    fn in_json(leak: &str) -> String {
        if leak.contains("\\u") {
            return leak.to_owned();
        }
        let escaped = serde_json::to_string(leak).unwrap();
        escaped.strip_prefix('"').and_then(|e| e.strip_suffix('"')).unwrap().to_owned()
    }

    #[test]
    fn the_console_check_refuses_every_kind_that_survives_and_passes_what_a_bundle_is_made_of() {
        for text in clean_texts() {
            assert!(!private_survives(&text), "refused a clean bundle: {text}");
        }
        for (what, leak) in leaks() {
            assert!(private_survives(&leak), "{what} passed alone");
            // Inside a bundle too: in a JSON string (escaped as JSON escapes it) and in Markdown.
            let inner = in_json(&leak);
            for text in clean_texts() {
                let inside = text.replacen("host-a1b2c3d4 ran", &format!("{inner} ran"), 1);
                let inside = if inside == text { format!("{text}\n{leak}\n") } else { inside };
                assert!(private_survives(&inside), "{what} passed inside a bundle");
            }
        }
    }

    #[test]
    fn a_word_of_a_bundle_is_put_aside_only_where_it_stands_alone() {
        let v = neutral_view("\"credentials\": 2, host-a1b2c3d4 \"bundle_sha256\":\"{}\" spudguard.community-case.v1");
        assert!(v.starts_with("\"\": 2, pseudonym ") && v.ends_with(" schema"), "{v}");
        // A digest only after its label; a pseudonym only alone; a key name only as a key.
        let hex = "cd".repeat(32);
        assert!(neutral_view(&format!("bundle_sha256 {hex}")).ends_with("digest"));
        assert_eq!(neutral_view(&format!("note {hex}")), format!("note {hex}"));
        for kept in [
            "host-a1b2c3d4.lan",
            "xhost-a1b2c3d4",
            "host-a1b2c3d4e",
            "host-A1B2C3D4",
            "\"credentials\" is a word",
            "\"password\": 1",
        ] {
            assert_eq!(neutral_view(kept), kept);
        }
        assert_eq!(json_unescaped(r#"a\"b\\c\/d\ne\u0040f\q\u00zz"#), "a\"b\\c/d e@f\\q\\u00zz");
        // A uid:gid, the next flag and exact known markers are not a secret given to a flag.
        for fine in [
            "docker run -u 1000:1000 x",
            "--password --verbose",
            "--token <secret-redacted>",
            "--secret [REDACTED-SECRET]",
            "-u root",
        ] {
            assert!(!secret_flag(fine), "{fine}");
        }
        // Astra R8 P1 #4: `--private-key`, `--proxy-user`, and prefix-spoofed markers are refused.
        let proxy_cred = ["curl --proxy-user ops", ":", "Synthetic", "Pass99 https://example.invalid"].concat();
        for bad in [
            "tool --private-key not-a-marker",
            proxy_cred.as_str(),
            "tool --token <secret-redacted>leaked",
            "tool --secret [REDACTED-SECRET]leaked",
            "tool --password <not-a-marker>",
        ] {
            assert!(secret_flag(bad), "should refuse: {bad}");
            assert!(private_survives(bad), "private_survives should refuse: {bad}");
        }
    }

    #[test]
    fn the_check_refuses_leaks_in_a_bundle_and_in_every_line_of_a_batch() {
        use sha2::{Digest, Sha256};
        let texts = clean_texts();
        let (json, markdown) = (texts[0].clone(), texts[1].clone());
        let a = CommunityExportArtifact {
            json,
            markdown,
            bundle_sha256: "ab".repeat(32),
            redaction_total: 5,
            redaction_tallies: vec![("ip".into(), 3), ("key".into(), 2)],
            summary_line: "host-a1b2c3d4 ran a timer (case-1a2b3c4d).".into(),
            privacy_notice: "Sanitized community learning case — private hostnames, IPs, MACs, user paths, emails and credentials removed.".into(),
            checklist: vec!["No credentials, tokens, keys or user paths remain".into()],
        };
        assert_eq!(community_artifact_refusal(&a), None);
        let jsonl = format!("{}\n{}\n", texts[2], texts[3]);
        let batch = |jsonl: String| CommunityBatchExportArtifact {
            schema: COMMUNITY_BATCH_SCHEMA.into(),
            case_count: 1,
            skipped_leak_count: 0,
            filter: "all".into(),
            batch_sha256: hex::encode(Sha256::digest(jsonl.as_bytes())),
            byte_len: jsonl.len(),
            preview_lines: jsonl.lines().map(str::to_owned).collect(),
            jsonl,
            scrub_totals: vec![],
            scrub_total: 0,
        };
        assert_eq!(community_batch_artifact_refusal(&batch(jsonl.clone())), None);
        for (what, leak) in leaks() {
            let inner = in_json(&leak);
            for field in [0usize, 1, 2, 3] {
                let mut b = a.clone();
                match field {
                    0 => b.json = b.json.replacen("host-a1b2c3d4 ran", &format!("{inner} ran"), 1),
                    1 => b.markdown.push_str(&format!("\n{leak}\n")),
                    2 => b.summary_line = format!("{} {leak}", b.summary_line),
                    _ => b.checklist.push(leak.clone()),
                }
                assert_eq!(
                    community_artifact_refusal(&b),
                    Some("community_export_private_data"),
                    "{what} in field {field}"
                );
            }
            let leaked = jsonl.replacen("talked to <ip-redacted>", &format!("talked to {inner}"), 1);
            assert_ne!(leaked, jsonl);
            assert_eq!(
                community_batch_artifact_refusal(&batch(leaked)),
                Some("community_batch_private_data"),
                "{what} in a batch line"
            );
        }
    }

    /// What `serde_json` makes of a line, as the check read it before Wave 39N.
    fn parsed_schema(line: &str) -> Option<Option<String>> {
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(serde_json::Value::Object(o)) => {
                Some(o.get("schema").and_then(serde_json::Value::as_str).map(str::to_owned))
            }
            _ => None,
        }
    }

    const JSON_PIECES: &[&str] = &[
        "{",
        "}",
        "[",
        "]",
        "\"schema\"",
        "\"sch\\u0065ma\"",
        ":",
        ",",
        "\"x\"",
        "\"spudguard.community-case.v1\"",
        "1e400",
        "-0",
        "01",
        "1.",
        "1.5e3",
        "18446744073709551616",
        "\"\\ud800\"",
        "\"\\ud800\\udc00\"",
        "\"\\q\"",
        "\"a\\\"b\"",
        "null",
        "true",
        "tru",
        " ",
        "\n",
        "\"\u{1}\"",
        "\"\u{e9}\"",
        "x",
    ];

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig { cases: 2_000, failure_persistence: None, ..Default::default() })]
        /// Wave 39N: the line check without a parsed map takes and refuses exactly what a parsed
        /// `serde_json::Value` did, and reads the same `schema`.
        #[test]
        fn the_line_check_takes_exactly_what_a_parsed_value_takes(pieces in proptest::collection::vec(proptest::sample::select(JSON_PIECES), 0..20)) {
            let text = pieces.concat();
            for line in [text.clone(), format!("{{\"a\":{text},\"schema\":\"s\"}}"), format!("{{\"schema\":{text}}}")] {
                proptest::prop_assert_eq!(json_object_schema(&line), parsed_schema(&line), "{:?}", line);
            }
        }
    }

    #[test]
    fn the_line_check_refuses_what_is_not_one_object_and_duplicate_schema() {
        for line in [
            String::new(),
            "[]".into(),
            "\"x\"".into(),
            "123".into(),
            "null".into(),
            "{} x".into(),
            "{}{}".into(),
            "{\"a\":1e400}".into(),
            "{\"a\":\"\\ud800\"}".into(),
            "{\"a\":tru}".into(),
            format!("{}{}", "{\"a\":".repeat(200), "}".repeat(200)),
        ] {
            assert_eq!(json_object_schema(&line), None, "{line}");
            assert_eq!(parsed_schema(&line), None, "{line}");
        }
        // Astra R11 P1: duplicate `schema` keys (including JSON-escaped equivalents) are refused.
        for dup in [
            "{\"schema\":\"a\",\"schema\":\"b\"}",
            "{\"schema\":\"b\",\"schema\":2}",
            "{\"schema\":2,\"schema\":\"b\"}",
            "{\"schema\":\"a\",\"sch\\u0065ma\":\"b\"}",
            "{\"sch\\u0065ma\":\"a\",\"schema\":\"b\"}",
        ] {
            assert_eq!(json_object_schema(dup), None, "{dup}");
        }
        for (line, schema) in [
            ("{}", None),
            (" {\"schema\":\"q\"} ", Some("q")),
            ("{\"sch\\u0065ma\":\"e\"}", Some("e")),
            ("{\"schema\":[\"x\"]}", None),
        ] {
            assert_eq!(json_object_schema(line), Some(schema.map(str::to_owned)), "{line}");
            assert_eq!(parsed_schema(line), Some(schema.map(str::to_owned)), "{line}");
        }
        // End-to-end refusal on a batch artifact carrying every duplicate-schema variant (Astra R12 P3).
        let base = realistic_batch(1);
        for replacement in [
            "\"schema\":\"wrong\",\"schema\":\"spudguard.community-case.v1\"",
            "\"schema\":\"spudguard.community-case.v1\",\"schema\":2",
            "\"schema\":2,\"schema\":\"spudguard.community-case.v1\"",
            "\"schema\":\"wrong\",\"sch\\u0065ma\":\"spudguard.community-case.v1\"",
            "\"sch\\u0065ma\":\"wrong\",\"schema\":\"spudguard.community-case.v1\"",
        ] {
            let mut batch = base.clone();
            let dup_line = batch.jsonl.replacen("\"schema\":\"spudguard.community-case.v1\"", replacement, 1);
            assert_ne!(dup_line, batch.jsonl, "{replacement}");
            batch.byte_len = dup_line.len();
            batch.batch_sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(dup_line.as_bytes()));
            batch.preview_lines = dup_line.lines().take(MAX_COMMUNITY_BATCH_PREVIEW_LINES).map(str::to_owned).collect();
            batch.jsonl = dup_line;
            assert_eq!(community_batch_artifact_refusal(&batch), Some("community_batch_invalid"), "{replacement}");
        }
    }

    /// A batch of `count` realistic case lines of about 2 KB each, as the manager's scrub writes
    /// them: pseudonyms, markers, escaped quotes, a labelled digest, counts and prose.
    fn realistic_batch(count: usize) -> CommunityBatchExportArtifact {
        use sha2::{Digest, Sha256};
        let digest = "ab".repeat(32);
        let header = format!(
            "{{\"schema\":\"spudguard.community-case-batch.v1\",\"case_schema\":\"spudguard.community-case.v1\",\"case_count\":{count},\"skipped_leak_count\":0,\"filter\":\"all\",\"exported_day_utc\":\"2026-01-01\",\"redactions_summary\":\"values replaced across {count} case(s)\"}}"
        );
        let mut jsonl = header;
        jsonl.push('\n');
        for i in 0..count {
            let line = serde_json::json!({
                "schema": COMMUNITY_BATCH_CASE_SCHEMA,
                "privacy_notice": "Sanitized community learning case: private hostnames, IPs, MACs, user paths, emails and credentials removed. Read it before you share it.",
                "limitation": "The scrub cannot know every private word; read the case before you share it.",
                "review_checklist": ["No real host names, domain names or site names remain", "No real IP addresses or MAC addresses remain", "No credentials, tokens, keys or home paths remain"],
                "spudguard_version": "1.4.2",
                "os_family": "linux",
                "contribution_kind": "true_attack",
                "owner_ruling": "suspicious",
                "severity": if i % 4 == 0 { "high" } else { "medium" },
                "state": "closed",
                "rule_codes": ["persistence_timer_added", "outbound_new_destination", "sudo_burst"],
                "case_pseudonym": format!("case-{:08x}", 0x1a2b_0000u32 + i as u32),
                "case_date_utc": "2026-01-01",
                "host_pseudonym": "host-a1b2c3d4",
                "line1_disposition": "needs_review",
                "line2_disposition": "suspicious",
                "line3_disposition": "contain",
                "line3_why": "host-a1b2c3d4 ran \"password=<secret-redacted>\" as user-3c4d5e6f from ip-11223344 and <ip-redacted>; it read /home/<user-redacted>/... then wrote a timer unit and called out on 443/tcp twice within a minute, which the baseline of this machine has never shown.",
                "playbook_outcome": "quarantine_dry_run",
                "operator_context": "Seen once during a maintenance window; the owner had not planned any change that day.",
                "summary_lines": [
                    "host-a1b2c3d4 added sample-updater.timer for user-3c4d5e6f",
                    "Read /home/<user-redacted>/... and talked to <ip-redacted> on 443/tcp",
                    "token: <secret-redacted> was passed on a command line and replaced",
                    "C:\\Users\\<user-redacted>\\... was named in a log line",
                ],
                "ai_verdict_summary": "Likely a persistence attempt: a new timer, an outbound connection to a new destination and a burst of sudo, in that order, within ninety seconds.",
                "timeline_notes": [
                    "<time-redacted> timer unit written by user-3c4d5e6f",
                    "<time-redacted> outbound connection to <ip-redacted> on 443/tcp",
                    "<time-redacted> sudo used five times by user-3c4d5e6f",
                    "<time-redacted> card <mac-redacted> seen on <private-domain-redacted>",
                ],
                "redaction_counts": {"ip_addresses": 3, "mac_addresses": 1, "user_paths": 2, "private_domains": 1, "email_addresses": 0, "credentials": 2, "known_names": 2, "site_terms": 0, "long_hex": 0, "timestamps": 4, "links_defanged": 0},
                "bundle_sha256": digest,
            });
            jsonl.push_str(&serde_json::to_string(&line).unwrap());
            jsonl.push('\n');
        }
        CommunityBatchExportArtifact {
            schema: COMMUNITY_BATCH_SCHEMA.into(),
            case_count: count,
            skipped_leak_count: 0,
            filter: "all".into(),
            batch_sha256: hex::encode(Sha256::digest(jsonl.as_bytes())),
            byte_len: jsonl.len(),
            preview_lines: jsonl.lines().take(MAX_COMMUNITY_BATCH_PREVIEW_LINES).map(str::to_owned).collect(),
            jsonl,
            scrub_totals: vec![],
            scrub_total: 0,
        }
    }

    /// Wave 39N: the console's check of the largest batch, 5,000 realistic lines of about 2 KB,
    /// timed. Run in release: `cargo test --release -p spud-console --lib bench_ -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing; run in release with --ignored --nocapture"]
    fn bench_community_batch_artifact_refusal_of_5000_realistic_lines() {
        let a = realistic_batch(MAX_COMMUNITY_BATCH_CASES as usize);
        let per_line = a.jsonl.len() / (a.case_count + 1);
        assert!((1_800..=2_600).contains(&per_line), "{per_line} bytes a line");
        assert_eq!(community_batch_artifact_refusal(&a), None);
        let runs = 5;
        let mut best = std::time::Duration::MAX;
        for _ in 0..runs {
            let t = std::time::Instant::now();
            assert_eq!(std::hint::black_box(community_batch_artifact_refusal(std::hint::black_box(&a))), None);
            best = best.min(t.elapsed());
        }
        println!(
            "community_batch_artifact_refusal: {} lines, {:.1} MB, {per_line} B/line: best of {runs} {:.3} s ({:.1} us/line)",
            a.case_count + 1,
            a.jsonl.len() as f64 / 1e6,
            best.as_secs_f64(),
            best.as_secs_f64() * 1e6 / (a.case_count + 1) as f64
        );
    }

    #[test]
    fn nothing_is_wired_by_default_and_the_demo_is_marked_a_preview() {
        let none = UiBridges::default();
        assert!(none.oauth.is_none() && none.agent_link.is_none() && none.notify_test.is_none());
        assert!(none.case_export.is_none() && none.backup_verify.is_none() && none.sensor_gateway.is_none());
        assert!(!none.preview && none.playbooks_dir.is_none() && none.line3_secrets_dir.is_none());
        let demo = demo::bridges();
        assert!(demo.preview);
        // The demo's bridges do nothing when asked to.
        let oauth = demo.oauth.as_ref().map(|o| (o.start("openrouter"), o.poll("github"), o.disconnect("openrouter")));
        assert_eq!(
            oauth,
            Some((Err(BridgeError("sample_data")), Err(BridgeError("sample_data")), Err(BridgeError("sample_data"))))
        );
        assert!(format!("{demo:?}").contains("preview: true"));
        // Its gateway is a documentation name, and the pin is a digest.
        let gateway = demo
            .sensor_gateway
            .as_ref()
            .map(|g| (g.host.ends_with(".example.test"), crate::validate::is_sha256_hex(&g.key_sha256)));
        assert_eq!(gateway, Some((true, true)));
    }

    #[test]
    fn what_a_bridge_says_is_cut_to_a_label_or_a_code() {
        assert_eq!(label("  Sample account \u{202e}x  ").as_deref(), Some("Sample account \u{fffd}x"));
        assert_eq!(label(" \n "), None);
        assert_eq!(label(&"a".repeat(200)).map(|l| l.len()), Some(64));
        assert_eq!(code_or(Some("timeout"), "failed"), "timeout");
        assert_eq!(code_or(Some("Bearer sk-live"), "failed"), "failed");
        assert_eq!(code_or(None, "failed"), "failed");
        assert_eq!(BridgeError("not a code").code(), "bridge_failed");
        assert_eq!(BridgeError("rate_limited").code(), "rate_limited");
    }

    /// Wave 30A: a bridge written before the pull of one sensor and the search offers neither,
    /// and a query is taken only of its own shape.
    #[test]
    fn a_blackbox_query_is_taken_only_of_its_shape_and_an_older_bridge_offers_nothing_new() {
        let demo = demo::bridges();
        let b = demo.blackbox_audit.as_ref().unwrap();
        assert_eq!(b.list_boxes(), Err(BridgeError("not_supported")));
        assert_eq!(
            b.pull_device(&BlackboxPullRequest { device: "a".repeat(64), window_secs: 900 }),
            Err(BridgeError("not_supported"))
        );
        assert_eq!(b.search_pulled(&BlackboxSearchQuery::default()), Err(BridgeError("not_supported")));
        let q = |device: Option<&str>, pull: Option<&str>, source: Option<&str>| BlackboxSearchQuery {
            device: device.map(str::to_owned),
            pull_id: pull.map(str::to_owned),
            source: source.map(str::to_owned),
            ..Default::default()
        };
        assert_eq!(q(Some(&"A".repeat(64)), None, None).checked(), Err(BridgeError("bad_device")));
        assert_eq!(q(Some(&"a".repeat(63)), None, None).checked(), Err(BridgeError("bad_device")));
        assert_eq!(q(None, Some("pull-"), None).checked(), Err(BridgeError("bad_pull_id")));
        assert_eq!(q(None, Some("pull-a/b"), None).checked(), Err(BridgeError("bad_pull_id")));
        assert_eq!(q(None, Some(&format!("pull-{}", "a".repeat(65))), None).checked(), Err(BridgeError("bad_pull_id")));
        assert_eq!(q(None, None, Some("health")).checked(), Err(BridgeError("bad_source")));
        // Empty fields are no filter; the page is clamped; the keyword is cleaned and cut.
        let ok = BlackboxSearchQuery {
            device: Some(String::new()),
            q: Some(format!(" \u{7}x{}\n ", "y".repeat(300))),
            limit: 0,
            offset: 9_999,
            ..q(None, Some("pull-0a_b-1"), Some("net"))
        };
        let ok = ok.checked().unwrap();
        assert_eq!(
            (ok.device, ok.pull_id.as_deref(), ok.source.as_deref(), ok.limit, ok.offset),
            (None, Some("pull-0a_b-1"), Some("net"), 1, MAX_SEARCH_OFFSET)
        );
        assert_eq!(ok.q.as_ref().map(|s| (s.chars().count(), s.starts_with('x'))), Some((MAX_SEARCH_TEXT, true)));
        assert_eq!(
            BlackboxSearchQuery { limit: 500, q: Some(" \t ".into()), ..Default::default() }
                .checked()
                .map(|c| (c.limit, c.q)),
            Ok((MAX_SEARCH_PAGE, None))
        );
    }
}
