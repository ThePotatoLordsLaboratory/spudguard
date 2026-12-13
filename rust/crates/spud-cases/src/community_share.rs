//! One case as a **community learning case**: a sanitized bundle an operator may choose to post
//! on GitHub so others can improve SpudGuard's rules, baselines, playbooks and open training data.
//!
//! ```text
//! case + ruling + verdicts ──▶ sanitized_export::scrub_case ──▶ community layer ──▶ JSON / Markdown ──▶ check
//!                              (known names, site terms,        (tokens, .intranet,                    (refuses a
//!                               addresses, keys, secrets)        user paths, times)                     survivor)
//! ```
//!
//! - **Opt-in only.** Nothing here sends, stores or schedules anything. The caller renders a
//!   bundle when the operator asks for one, and the operator posts it, or does not.
//! - **On top of [`crate::sanitized_export`].** Its salted pseudonyms (`host-`, `ip-`, `user-`
//!   and eight hex digits) and its pattern scrubber run first, over every text field, with the
//!   site's own [`CommunityShareInput::extra_private_terms`] and the raw case id added as names
//!   that must go. This layer then removes what that scrubber leaves: forge tokens (`ghp_`,
//!   `github_pat_`, `sk-`, `xoxb-` and the like), `.intranet` and `.localdomain` names, every
//!   home folder (`/home/…`, `/Users/…`, `C:\Users\…`, a pseudonym included) and exact times.
//! - **Nothing that fingerprints the site by itself.** No raw case id (a salted `case-` and eight
//!   hex digits instead), no exact timestamps (a UTC date at most), no evidence digest, no
//!   address or account lists.
//! - **The check fails closed.** Each rendered document is read once more as bytes, with the
//!   checks of [`crate::sanitized_export::verify_sanitized_bytes`] and those of this layer, and
//!   refused if a known name, a site term, a private pattern or an exact time is still in it.
//!
//! Use a new random salt for every bundle: two bundles of one site must not be linkable.
//!
//! What it cannot do: recognise a private name nobody listed. The bundle says so
//! ([`COMMUNITY_LIMITATION`]) and carries a review checklist.

use crate::error::Result;
use crate::sanitized_export::{self, LeakGuard, SITE_PSEUDONYM, SanitizedExportInput, SharedTerms};
use crate::sql::reject;
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::OnceLock;

/// The `schema` of a bundle.
pub const COMMUNITY_CASE_SCHEMA: &str = "spudguard.community-case.v1";
/// What every bundle says it is.
pub const COMMUNITY_PRIVACY_NOTICE: &str = "Sanitized community learning case — private hostnames, IPs, MACs, user paths, emails and credentials removed. Review every line before posting to GitHub.";
/// What every bundle says it may have missed.
pub const COMMUNITY_LIMITATION: &str = "Automatic redaction cannot recognise every private name. List your own names as extra private terms and read this case before you share it.";
/// What the operator checks before posting.
pub const REVIEW_CHECKLIST: [&str; 3] = [
    "No real hostnames, domain names or site names remain",
    "No real IP addresses or MAC addresses remain",
    "No credentials, tokens, keys or user paths remain",
];
/// Longest operator note, in characters. A longer one is refused, not cut: a cut could leave
/// half of a secret that is no longer recognised.
pub const MAX_OPERATOR_NOTE_CHARS: usize = 600;
/// Longest line-3 reason or playbook outcome, in characters.
pub const MAX_FREE_TEXT_CHARS: usize = 4_000;
/// Longest disposition code, in characters.
pub const MAX_CODE_CHARS: usize = 48;
/// Longest SpudGuard version, in characters.
pub const MAX_VERSION_CHARS: usize = 32;
/// Most site terms.
pub const MAX_PRIVATE_TERMS: usize = sanitized_export::MAX_ITEMS;
/// The coarse operating-system families a bundle may name.
pub const OS_FAMILIES: [&str; 13] = [
    "linux",
    "windows",
    "macos",
    "freebsd",
    "openbsd",
    "netbsd",
    "android",
    "ios",
    "chromeos",
    "network_device",
    "iot",
    "container",
    "other",
];

const LEAK: &str = "community_share_leak";
const INPUT: &str = "community_share_input";
const LIMIT: &str = "community_share_limit";

// ------------------------------------------------------------------- kinds

/// What the case teaches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommunityContributionKind {
    #[default]
    FalsePositive,
    TrueAttack,
    RoutinePattern,
    PlaybookOutcome,
    ModelFeedback,
}

impl CommunityContributionKind {
    pub const ALL: [Self; 5] =
        [Self::FalsePositive, Self::TrueAttack, Self::RoutinePattern, Self::PlaybookOutcome, Self::ModelFeedback];

    pub fn code(self) -> &'static str {
        match self {
            Self::FalsePositive => "false_positive",
            Self::TrueAttack => "true_attack",
            Self::RoutinePattern => "routine_pattern",
            Self::PlaybookOutcome => "playbook_outcome",
            Self::ModelFeedback => "model_feedback",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::FalsePositive => "False positive — safe activity flagged as suspicious",
            Self::TrueAttack => "Confirmed attack or intrusion attempt",
            Self::RoutinePattern => "Common routine activity worth teaching SpudGuard",
            Self::PlaybookOutcome => "Action playbook / quarantine / repair outcome",
            Self::ModelFeedback => "AI triage feedback — model verdict vs owner ruling",
        }
    }

    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == code)
    }
}

/// What the owner ruled about the case.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommunityOwnerRuling {
    SafeRoutine,
    NeedsLook,
    Suspicious,
    #[default]
    Unruled,
}

impl CommunityOwnerRuling {
    pub const ALL: [Self; 4] = [Self::SafeRoutine, Self::NeedsLook, Self::Suspicious, Self::Unruled];

    pub fn code(self) -> &'static str {
        match self {
            Self::SafeRoutine => "safe_routine",
            Self::NeedsLook => "needs_look",
            Self::Suspicious => "suspicious",
            Self::Unruled => "unruled",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SafeRoutine => "Safe routine activity",
            Self::NeedsLook => "Needs a closer look",
            Self::Suspicious => "Suspicious activity",
            Self::Unruled => "Not ruled by the owner yet",
        }
    }

    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == code)
    }
}

// ------------------------------------------------------------------- input

/// One case and what the site says about it, before anything is removed. `Debug` shows none of it.
#[derive(Clone, Default)]
pub struct CommunityShareInput {
    /// The facts of the case.
    pub export: SanitizedExportInput,
    pub contribution_kind: CommunityContributionKind,
    pub owner_ruling: CommunityOwnerRuling,
    /// `[0-9A-Za-z._+-]{1,32}`, such as `1.0.0`.
    pub spudguard_version: String,
    /// One of [`OS_FAMILIES`], in any case. Never a host name or a kernel build string.
    pub os_family: Option<String>,
    /// A code, `[A-Za-z0-9_.-]{1,48}`.
    pub line1_disposition: Option<String>,
    /// A code, `[A-Za-z0-9_.-]{1,48}`.
    pub line2_disposition: Option<String>,
    /// A code, `[A-Za-z0-9_.-]{1,48}`.
    pub line3_disposition: Option<String>,
    /// Scrubbed. At most [`MAX_FREE_TEXT_CHARS`].
    pub line3_why: Option<String>,
    /// Scrubbed. At most [`MAX_FREE_TEXT_CHARS`].
    pub playbook_outcome: Option<String>,
    /// A note for the community. Scrubbed. At most [`MAX_OPERATOR_NOTE_CHARS`].
    pub operator_context: Option<String>,
    /// Host names, domain suffixes, accounts and internal names that must not appear. Each is
    /// replaced wherever it stands alone, in any case, and a survivor refuses the bundle.
    pub extra_private_terms: Vec<String>,
}

impl fmt::Debug for CommunityShareInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommunityShareInput").finish_non_exhaustive()
    }
}

impl CommunityShareInput {
    fn check(&self) -> Result<()> {
        let version_ok = (1..=MAX_VERSION_CHARS).contains(&self.spudguard_version.len())
            && self
                .spudguard_version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
        let os_ok = self.os_family.as_deref().is_none_or(|os| OS_FAMILIES.contains(&os.to_ascii_lowercase().as_str()));
        let code_ok = |code: &Option<String>| {
            code.as_deref().is_none_or(|c| {
                (1..=MAX_CODE_CHARS).contains(&c.len())
                    && c.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            })
        };
        let codes = [&self.line1_disposition, &self.line2_disposition, &self.line3_disposition];
        if !version_ok || !os_ok || !codes.into_iter().all(code_ok) {
            return Err(reject(INPUT));
        }
        let within =
            |text: &Option<String>, chars: usize| text.as_deref().is_none_or(|t| t.chars().nth(chars).is_none());
        if !within(&self.line3_why, MAX_FREE_TEXT_CHARS)
            || !within(&self.playbook_outcome, MAX_FREE_TEXT_CHARS)
            || !within(&self.operator_context, MAX_OPERATOR_NOTE_CHARS)
            || self.extra_private_terms.len() > MAX_PRIVATE_TERMS
        {
            return Err(reject(LIMIT));
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ output

/// How many of each kind were removed from the texts of the case.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionSummary {
    /// IPv4 and IPv6 addresses, pseudonymized or removed.
    pub ip_addresses: u64,
    pub mac_addresses: u64,
    /// Home folders: `/home/…`, `/Users/…`, `C:\Users\…`.
    pub user_paths: u64,
    /// `.ts.net`, `.local`, `.lan`, `.internal`, `.home.arpa`, `.corp`, `.intranet` names.
    pub private_domains: u64,
    pub email_addresses: u64,
    /// Keys, tokens, passwords and other secrets.
    pub credentials: u64,
    /// Hosts and accounts of the case, replaced by their pseudonyms.
    pub known_names: u64,
    /// Site terms and the raw case id.
    pub site_terms: u64,
    pub long_hex: u64,
    /// Exact times cut to a date or removed.
    pub timestamps: u64,
    /// Links made inactive (`hxxp://`).
    pub links_defanged: u64,
}

impl RedactionSummary {
    /// Everything removed.
    pub fn total(&self) -> u64 {
        [
            self.ip_addresses,
            self.mac_addresses,
            self.user_paths,
            self.private_domains,
            self.email_addresses,
            self.credentials,
            self.known_names,
            self.site_terms,
            self.long_hex,
            self.timestamps,
            self.links_defanged,
        ]
        .iter()
        .sum()
    }

    fn of(base: &BTreeMap<&'static str, u64>) -> Self {
        let n = |key: &str| base.get(key).copied().unwrap_or_default();
        RedactionSummary {
            ip_addresses: n("addresses") + n("known_addresses"),
            mac_addresses: n("hardware_addresses"),
            user_paths: n("accounts"),
            private_domains: n("host_names"),
            email_addresses: n("email_addresses"),
            credentials: n("keys") + n("secrets"),
            known_names: n("known_hosts") + n("known_accounts"),
            site_terms: n("known_site_terms"),
            long_hex: n("long_hex"),
            timestamps: 0,
            links_defanged: n("links"),
        }
    }
}

/// One community learning case. Everything in it has been through both scrubbers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityCaseBundle {
    pub schema: String,
    pub privacy_notice: String,
    pub limitation: String,
    pub review_checklist: Vec<String>,
    pub spudguard_version: String,
    pub os_family: Option<String>,
    pub contribution_kind: String,
    pub owner_ruling: String,
    pub severity: String,
    pub state: String,
    pub rule_codes: Vec<String>,
    /// `case-` and eight hex digits of `SHA-256(salt || tag || case id)`, never the case id.
    pub case_pseudonym: String,
    /// The UTC date the case was opened, `YYYY-MM-DD`; never a time of day.
    pub case_date_utc: Option<String>,
    pub host_pseudonym: Option<String>,
    pub line1_disposition: Option<String>,
    pub line2_disposition: Option<String>,
    pub line3_disposition: Option<String>,
    pub line3_why: Option<String>,
    pub playbook_outcome: Option<String>,
    pub operator_context: Option<String>,
    pub summary_lines: Vec<String>,
    pub ai_verdict_summary: Option<String>,
    pub timeline_notes: Vec<String>,
    pub redaction_counts: RedactionSummary,
    /// SHA-256 of the canonical JSON of the bundle without this field (`spud_proto::digest`).
    /// It finds a changed bundle; it does not say who made it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bundle_sha256: String,
}

// --------------------------------------------------------------- the layer

/// What [`crate::sanitized_export`] does not remove, or not in the form a community case needs.
struct Layer {
    token: Regex,
    private_domain: Regex,
    /// The labels in front of a site term: of `box01.corp.example.test`, when the site listed
    /// `corp.example.test`, `box01.` is left over.
    site_prefix: Regex,
    /// A home folder: the folder (1), the account name (2) and the private path below it (3),
    /// which runs on over blanks while the next word goes on below it (`My Documents/x`).
    user_path: Regex,
    /// A home folder in quotes, whose name and path may hold blanks: the quote (1 or 4), the
    /// folder (2 or 5) and all up to the closing quote (3 or 6).
    quoted_user_path: Regex,
    /// Where a home folder starts, for the check (independent of how a path ends).
    home_folder: Regex,
    datetime: Regex,
    clock: Regex,
    epoch: Regex,
    /// What a survivor of the above looks like to the check.
    datetime_left: Regex,
    site_left: Regex,
}

impl Layer {
    fn new() -> std::result::Result<Self, regex::Error> {
        Ok(Layer {
            token: Regex::new(
                r"\bgh[pousr]_[A-Za-z0-9]{16,}|\bgithub_pat_[A-Za-z0-9_]{16,}|\bsk-[A-Za-z0-9_-]{16,}|\bxox[abposr]-[A-Za-z0-9-]{8,}|\bglpat-[A-Za-z0-9_-]{16,}|\bAKIA[0-9A-Z]{16}\b",
            )?,
            private_domain: Regex::new(
                r"(?i)[\p{L}\p{N}_.-]*[\p{L}\p{N}_-]\.(?:intranet|localdomain|internal|corp|local|lan|home\.arpa)\b",
            )?,
            site_prefix: Regex::new(&format!(r"(?:[\p{{L}}\p{{N}}_-]+\.)+{}\b", regex::escape(SITE_PSEUDONYM)))?,
            user_path: Regex::new(
                r#"(?i)(/home/|/users/|\b[a-z]:(?:\\+|/)users(?:\\+|/))(\[REDACTED-USER\]|[^/\\\s"'<>,;()\[\]{}]+)((?:[/\\][^\s"'<>,;()\[\]{}]*)?(?:[ \t]+[^/\\\s"'<>,;()\[\]{}][^/\\\s"'<>,;()\[\]{}]*[/\\][^\s"'<>,;()\[\]{}]*)*)"#,
            )?,
            quoted_user_path: Regex::new(
                r#"(?i)(")(/home/|/users/|\b[a-z]:(?:\\+|/)users(?:\\+|/))([^"\r\n]*)"|(')(/home/|/users/|\b[a-z]:(?:\\+|/)users(?:\\+|/))([^'\r\n]*)'"#,
            )?,
            home_folder: Regex::new(r"(?i)/home/|/users/|\b[a-z]:(?:\\+|/)users(?:\\+|/)")?,
            datetime: Regex::new(
                r"\b(\d{4}-\d{2}-\d{2})[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d{1,9})?)?(?:Z\b|[+-]\d{2}:?\d{2}\b| ?UTC\b)?",
            )?,
            clock: Regex::new(r"\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,9})?\b")?,
            epoch: Regex::new(r"\b1[0-9]{9}(?:[0-9]{3})?\b")?,
            datetime_left: Regex::new(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")?,
            site_left: Regex::new(&format!(r"[\p{{L}}\p{{N}}_-][@.]{}", regex::escape(SITE_PSEUDONYM)))?,
        })
    }

    /// A survivor in `text`, read as [`verify_sanitized_bytes`] reads it or as it stands.
    fn leaks(&self, text: &str) -> bool {
        let unredacted_path = self.user_path.captures_iter(text).any(|c| {
            c.get(2).is_some_and(|m| m.as_str() != "[REDACTED-USER]") || !tail_is_scrubbed(c.get(3).map_or("", |m| m.as_str()))
        });
        [&self.token, &self.private_domain, &self.datetime_left, &self.clock, &self.epoch, &self.site_left]
            .iter()
            .any(|r| r.is_match(text))
            || unredacted_path
            || self.home_path_survives(text)
    }

    /// Whether any home folder in `text`, quoted or not, blanks or not, is followed by anything
    /// but nothing at all, or exactly the account marker, then (optionally) separators and
    /// `...`, and then the end of the path. Independent of [`Self::user_path`]'s idea of where a
    /// path ends.
    fn home_path_survives(&self, text: &str) -> bool {
        self.home_folder.find_iter(text).any(|m| {
            let prefix = text.get(..m.start()).unwrap_or_default();
            let rest = text.get(m.end()..).unwrap_or_default();
            let open_quote = opening_quote_before(prefix);
            let ended = |s: &str| match open_quote {
                Some(q) => ends_quoted_path(s, q),
                None => ends_path(s),
            };
            let Some(after) = rest.strip_prefix("[REDACTED-USER]") else {
                // Nothing after the folder names no one; an opening bracket may start a name.
                let opens = rest.trim_start_matches(['.', '!', '?', ':']).starts_with(['[', '(', '{', '<', '‹']);
                return opens || !ended(rest);
            };
            if ended(after) {
                return false;
            }
            let below = after.trim_start_matches(['/', '\\']);
            if below.len() == after.len() {
                return true;
            }
            !(ended(below) || below.strip_prefix("...").is_some_and(ended))
        })
    }
}

/// If a home folder immediately follows an opening quote (`\"`, `"`, or `'`), return the exact
/// closing delimiter so whitespace inside the quoted path cannot terminate survivor validation.
fn opening_quote_before(prefix: &str) -> Option<&'static str> {
    if prefix.ends_with("\\\"") {
        Some("\\\"")
    } else if prefix.ends_with('"') {
        Some("\"")
    } else if prefix.ends_with('\'') {
        Some("'")
    } else {
        None
    }
}

/// Inside a quoted path, only the matching closing quote (not whitespace) ends the path.
fn ends_quoted_path(rest: &str, closing_quote: &str) -> bool {
    rest.starts_with(closing_quote)
}

/// Whether `rest` (what follows a path) starts where a path ends: after any sentence
/// punctuation, its end, a blank, a quote, a bracket or a table bar, or an escaped quote or bar
/// (`\"`, `\|`) of a JSON or Markdown rendering.
fn ends_path(rest: &str) -> bool {
    let after = rest.trim_start_matches(['.', '!', '?', ':']);
    let mut chars = after.chars();
    match chars.next() {
        None => true,
        Some(c) if c.is_whitespace() => true,
        Some('"' | '\'' | '`' | '<' | '>' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '‹' | '›') => true,
        Some('\\') => matches!(chars.next(), Some('"' | '\'' | '|')),
        Some(_) => false,
    }
}

/// What is left of the path below a home folder once scrubbed: nothing, separators, or a
/// separator and `...` (in a JSON rendering, perhaps with the backslash of the escaped quote that
/// closes a quoted path).
fn tail_is_scrubbed(tail: &str) -> bool {
    let below = tail.trim_start_matches(['/', '\\']);
    let separated = below.len() < tail.len();
    below.is_empty() || (separated && matches!(below, "..." | "...\\"))
}

/// The private path below a home folder replaced by `...` after its first separator (so a
/// Windows path keeps its `\`); nothing, or separators alone, stay. A tail that does not start
/// with a separator (a name that went on over a blank) gets the folder's own separator.
fn scrub_tail(tail: &str, folder: &str) -> String {
    if tail_is_scrubbed(tail) {
        return tail.to_owned();
    }
    let seps = tail.len() - tail.trim_start_matches(['/', '\\']).len();
    match tail.get(..seps).filter(|s| !s.is_empty()) {
        Some(sep) => format!("{sep}..."),
        None => format!("{}...", if folder.ends_with('\\') { "\\" } else { "/" }),
    }
}

/// A quoted home path as the scrubber leaves it: the folder, the account marker and `...` for
/// whatever followed the name, or `None` when it is that already (or names no one).
fn scrub_quoted(folder: &str, inner: &str) -> Option<(String, bool)> {
    let cut = inner.find(['/', '\\']).unwrap_or(inner.len());
    let (name, tail) = (inner.get(..cut)?, inner.get(cut..)?);
    if name.trim().is_empty() {
        return None;
    }
    // A name the base scrubber already took out (perhaps only its first word) was counted there.
    let named = !name.starts_with("[REDACTED-USER]");
    let scrubbed = scrub_tail(tail, folder);
    (name != "[REDACTED-USER]" || scrubbed != tail).then(|| (format!("{folder}[REDACTED-USER]{scrubbed}"), named))
}

fn layer() -> Result<&'static Layer> {
    static LAYER: OnceLock<Option<Layer>> = OnceLock::new();
    LAYER.get_or_init(|| Layer::new().ok()).as_ref().ok_or(reject("community_share_rules"))
}

/// The markers of [`crate::sanitized_export`] and of this layer, and what a bundle shows instead.
const MARKERS: [(&str, &str); 10] = [
    ("[REDACTED-IP]", "<ip-redacted>"),
    ("[REDACTED-MAC]", "<mac-redacted>"),
    ("[REDACTED-HOST]", "<private-domain-redacted>"),
    ("[REDACTED-USER]", "<user-redacted>"),
    ("[REDACTED-EMAIL]", "<email-redacted>"),
    ("[REDACTED-KEY]", "<key-redacted>"),
    ("[REDACTED-SECRET]", "<secret-redacted>"),
    ("[REDACTED-HEX]", "<hex-redacted>"),
    (TIME_MARKER, "<time-redacted>"),
    (SITE_PSEUDONYM, "<site-term-redacted>"),
];
const TIME_MARKER: &str = "[REDACTED-TIME]";

/// Finishes the texts the base scrubber returned, and counts what it removed.
struct Finisher {
    layer: &'static Layer,
    counts: RedactionSummary,
}

impl Finisher {
    fn rule(&self, text: String, rule: &Regex, with: impl Fn(&Captures<'_>) -> Option<String>) -> (String, u64) {
        let mut n = 0;
        let out = rule.replace_all(&text, |c: &Captures<'_>| match with(c) {
            Some(replacement) => {
                n += 1;
                replacement
            }
            None => c.get(0).map_or(String::new(), |m| m.as_str().to_owned()),
        });
        (out.into_owned(), n)
    }

    fn finish(&mut self, text: &str) -> String {
        let l = self.layer;
        let mark = |marker: &'static str| move |_: &Captures<'_>| Some(marker.to_owned());
        let (t, n) = self.rule(text.to_owned(), &l.token, mark("[REDACTED-SECRET]"));
        self.counts.credentials += n;
        let (t, n) = self.rule(t, &l.private_domain, mark("[REDACTED-HOST]"));
        self.counts.private_domains += n;
        let (t, _) = self.rule(t, &l.site_prefix, mark(SITE_PSEUDONYM));
        // A quoted home path, whose name and path may hold blanks, first: the whole of it up to
        // the closing quote goes (`"/home/alice/My Documents/key.txt"` becomes
        // `"/home/[REDACTED-USER]/..."`).
        let named = std::cell::Cell::new(0u64);
        let (t, _) = self.rule(t, &l.quoted_user_path, |c| {
            let (quote, folder, inner) = match (c.get(1), c.get(4)) {
                (Some(q), _) => (q.as_str(), c.get(2)?.as_str(), c.get(3)?.as_str()),
                (None, Some(q)) => (q.as_str(), c.get(5)?.as_str(), c.get(6)?.as_str()),
                (None, None) => return None,
            };
            let (scrubbed, was_named) = scrub_quoted(folder, inner)?;
            if was_named {
                named.set(named.get() + 1);
            }
            Some(format!("{quote}{scrubbed}{quote}"))
        });
        self.counts.user_paths += named.get();
        // The account name and the private path below it: `/home/alice/.ssh/id_ed25519`
        // becomes `/home/[REDACTED-USER]/...`.
        let (t, n) = self.rule(t, &l.user_path, |c| {
            let (folder, name) = (c.get(1)?.as_str(), c.get(2)?.as_str());
            let tail = scrub_tail(c.get(3).map_or("", |m| m.as_str()), folder);
            // A name already removed was counted by the base scrubber.
            (name != "[REDACTED-USER]").then(|| format!("{folder}[REDACTED-USER]{tail}"))
        });
        self.counts.user_paths += n;
        let (t, _) = self.rule(t, &l.user_path, |c| {
            let (folder, name, tail) = (c.get(1)?.as_str(), c.get(2)?.as_str(), c.get(3).map_or("", |m| m.as_str()));
            (!tail_is_scrubbed(tail)).then(|| format!("{folder}{name}{}", scrub_tail(tail, folder)))
        });
        let (t, n) = self.rule(t, &l.datetime, |c| Some(c.get(1)?.as_str().to_owned()));
        self.counts.timestamps += n;
        let (t, n) = self.rule(t, &l.clock, mark(TIME_MARKER));
        self.counts.timestamps += n;
        let (t, n) = self.rule(t, &l.epoch, mark(TIME_MARKER));
        self.counts.timestamps += n;
        // Only the markers below may bring angle brackets into a bundle.
        let mut t = t.replace('<', "‹").replace('>', "›");
        for (base, shown) in MARKERS {
            t = t.replace(base, shown);
        }
        t.trim().to_owned()
    }

    fn finish_opt(&mut self, text: Option<&str>) -> Option<String> {
        text.map(|t| self.finish(t)).filter(|t| !t.is_empty())
    }

    fn finish_all(&mut self, texts: &[String]) -> Vec<String> {
        texts.iter().map(|t| self.finish(t)).filter(|t| !t.is_empty()).collect()
    }
}

// ------------------------------------------------------------------- build

fn case_pseudonym(salt: &[u8; 32], case_id: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(salt);
    hash.update("community-case");
    hash.update(case_id);
    let hex = hex::encode(hash.finalize());
    format!("case-{}", hex.get(..8).unwrap_or_default())
}

/// Unix seconds as `2027-01-15`.
fn utc_date(seconds: i64) -> Option<String> {
    let date = time::OffsetDateTime::from_unix_timestamp(seconds).ok()?.date();
    Some(format!("{:04}-{:02}-{:02}", date.year(), u8::from(date.month()), date.day()))
}

/// A bundle and the guard its renderings are checked with.
struct Prepared {
    bundle: CommunityCaseBundle,
    guard: LeakGuard,
}

/// A private term as the scrub takes it: trimmed, without a leading dot. `None` when nothing is left.
fn private_term(term: &str) -> Option<String> {
    Some(term.trim().trim_start_matches('.').to_owned()).filter(|t| !t.is_empty())
}

fn prepare(input: &CommunityShareInput, salt: &[u8; 32]) -> Result<Prepared> {
    prepare_with(input, None, salt, true)
}

/// [`prepare`], with the `shared` terms of a batch besides the case's own. `verify_pretty`: check
/// the pretty JSON before the bundle is returned, as every single case is. A batch passes `false`
/// because it never hands out the pretty JSON: [`case_line`] checks the one compact line it does
/// hand out, with the same guard, right after.
fn prepare_with(
    input: &CommunityShareInput,
    shared: Option<&SharedTerms>,
    salt: &[u8; 32],
    verify_pretty: bool,
) -> Result<Prepared> {
    input.check()?;
    let terms: Vec<String> = input
        .extra_private_terms
        .iter()
        .filter_map(|t| private_term(t))
        // A shared term is a name of the case already.
        .filter(|t| !shared.is_some_and(|s| s.holds(t)))
        .collect();
    // The site's case id is a site name too: the scrub adds it to these.
    let extra = vec![input.line3_why.clone(), input.playbook_outcome.clone(), input.operator_context.clone()];
    let scrubbed = sanitized_export::scrub_case(&input.export, &terms, shared, extra, salt)?;
    let d = &scrubbed.document;
    let mut f = Finisher { layer: layer()?, counts: RedactionSummary::of(&d.redaction_counts) };
    let mut extra = scrubbed.extra.iter().map(Option::as_deref);
    let (why, outcome, note) = (extra.next().flatten(), extra.next().flatten(), extra.next().flatten());
    let mut bundle = CommunityCaseBundle {
        schema: COMMUNITY_CASE_SCHEMA.to_owned(),
        privacy_notice: COMMUNITY_PRIVACY_NOTICE.to_owned(),
        limitation: COMMUNITY_LIMITATION.to_owned(),
        review_checklist: REVIEW_CHECKLIST.iter().map(|s| (*s).to_owned()).collect(),
        spudguard_version: input.spudguard_version.clone(),
        os_family: input.os_family.as_deref().map(str::to_ascii_lowercase),
        contribution_kind: input.contribution_kind.code().to_owned(),
        owner_ruling: input.owner_ruling.code().to_owned(),
        severity: f.finish(&d.severity),
        state: f.finish(&d.state),
        rule_codes: f.finish_all(&d.rule_codes),
        case_pseudonym: case_pseudonym(salt, &input.export.case_id),
        case_date_utc: input.export.created_utc.and_then(utc_date),
        host_pseudonym: d.host_label.clone(),
        line1_disposition: input.line1_disposition.clone(),
        line2_disposition: input.line2_disposition.clone(),
        line3_disposition: input.line3_disposition.clone(),
        line3_why: f.finish_opt(why),
        playbook_outcome: f.finish_opt(outcome),
        operator_context: f.finish_opt(note),
        summary_lines: f.finish_all(&d.summary_lines),
        ai_verdict_summary: f.finish_opt(d.ai_verdict_summary.as_deref()),
        timeline_notes: f.finish_all(&d.timeline_notes),
        redaction_counts: RedactionSummary::default(),
        bundle_sha256: String::new(),
    };
    bundle.redaction_counts = f.counts;
    bundle.bundle_sha256 = spud_proto::digest(&bundle).map_err(|_| reject(INPUT))?.as_str().to_owned();
    let prepared = Prepared { bundle, guard: scrubbed.guard };
    if verify_pretty {
        prepared.json()?;
    }
    Ok(prepared)
}

impl Prepared {
    fn json(&self) -> Result<String> {
        let json = serde_json::to_string_pretty(&self.bundle).map_err(|_| reject(INPUT))?;
        verify(&json, &self.bundle, &self.guard)?;
        Ok(json)
    }

    fn markdown(&self) -> Result<String> {
        let page = render_markdown(&self.bundle, &self.json()?);
        verify(&page, &self.bundle, &self.guard)?;
        Ok(page)
    }
}

/// Sanitize one case as a community learning case. `salt` must be random and new for every
/// bundle; all zeros is refused. The bundle's JSON has passed the check.
pub fn build_community_case(input: &CommunityShareInput, salt: &[u8; 32]) -> Result<CommunityCaseBundle> {
    Ok(prepare(input, salt)?.bundle)
}

/// The bundle as pretty JSON, checked: refused (`community_share_leak`) if anything known or
/// private survived.
pub fn render_community_case_json(input: &CommunityShareInput, salt: &[u8; 32]) -> Result<String> {
    prepare(input, salt)?.json()
}

/// The bundle as a GitHub issue or pull request body: a summary table, the review checklist and
/// the JSON in a fenced block. Checked like the JSON. Free text appears only inside the fenced
/// block and the table holds only code spans, so nothing in it mentions, links or renders HTML.
pub fn render_community_case_markdown(input: &CommunityShareInput, salt: &[u8; 32]) -> Result<String> {
    prepare(input, salt)?.markdown()
}

// ---------------------------------------------------------------- markdown

const MD_TITLE: &str = "### SpudGuard community learning case";
const MD_TABLE: &str = "| Field | Value |\n| --- | --- |";
const MD_REDACTIONS: &str = "#### What was removed\n\n| What | Count |\n| --- | ---: |";
const MD_CHECKLIST: &str = "#### Review before posting";
const MD_BUNDLE: &str = "#### Bundle";
const MD_FOOT: &str = "_Made on request. Nothing was sent anywhere; post this only after you have read every line._";
const NOT_RECORDED: &str = "—";

const FIELD_ROWS: [&str; 14] = [
    "Contribution",
    "Owner ruling",
    "Severity",
    "State",
    "Rules",
    "Case",
    "Date (UTC)",
    "Host",
    "SpudGuard version",
    "OS family",
    "Line 1 verdict",
    "Line 2 verdict",
    "Line 3 verdict",
    "Bundle SHA-256",
];
const COUNT_ROWS: [&str; 12] = [
    "IP addresses",
    "MAC addresses",
    "User paths",
    "Private domains",
    "E-mail addresses",
    "Credentials",
    "Known names",
    "Site terms",
    "Long hex strings",
    "Exact times",
    "Links made inactive",
    "Total",
];
/// The keys of the JSON, for the check to put aside.
const JSON_KEYS: [&str; 37] = [
    "schema",
    "privacy_notice",
    "limitation",
    "review_checklist",
    "spudguard_version",
    "os_family",
    "contribution_kind",
    "owner_ruling",
    "severity",
    "state",
    "rule_codes",
    "case_pseudonym",
    "case_date_utc",
    "host_pseudonym",
    "line1_disposition",
    "line2_disposition",
    "line3_disposition",
    "line3_why",
    "playbook_outcome",
    "operator_context",
    "summary_lines",
    "ai_verdict_summary",
    "timeline_notes",
    "redaction_counts",
    "bundle_sha256",
    "ip_addresses",
    "mac_addresses",
    "user_paths",
    "private_domains",
    "email_addresses",
    "credentials",
    "known_names",
    "site_terms",
    "long_hex",
    "timestamps",
    "links_defanged",
    "total",
];

/// `text` as one inline code span of a table cell: inert, whatever it holds.
fn code_span(text: &str) -> String {
    let text = text.replace(['\n', '\r', '\t'], " ").replace('|', "\\|");
    let fence = "`".repeat(longest_backtick_run(&text) + 1);
    let pad = if text.starts_with('`') || text.ends_with('`') { " " } else { "" };
    format!("{fence}{pad}{text}{pad}{fence}")
}

fn longest_backtick_run(text: &str) -> usize {
    text.split(|c| c != '`').map(str::len).max().unwrap_or(0)
}

fn row(page: &mut String, name: &str, value: &str) {
    page.push_str(&format!("| {name} | {value} |\n"));
}

fn render_markdown(b: &CommunityCaseBundle, json: &str) -> String {
    let opt = |v: &Option<String>| v.as_deref().map_or_else(|| NOT_RECORDED.to_owned(), code_span);
    let kind = CommunityContributionKind::parse(&b.contribution_kind).map_or("", |k| k.label());
    let ruling = CommunityOwnerRuling::parse(&b.owner_ruling).map_or("", |r| r.label());
    let rules = if b.rule_codes.is_empty() {
        NOT_RECORDED.to_owned()
    } else {
        b.rule_codes.iter().map(|c| code_span(c)).collect::<Vec<_>>().join(", ")
    };
    let values = [
        format!("{} {kind}", code_span(&b.contribution_kind)),
        format!("{} {ruling}", code_span(&b.owner_ruling)),
        code_span(&b.severity),
        code_span(&b.state),
        rules,
        code_span(&b.case_pseudonym),
        opt(&b.case_date_utc),
        opt(&b.host_pseudonym),
        code_span(&b.spudguard_version),
        opt(&b.os_family),
        opt(&b.line1_disposition),
        opt(&b.line2_disposition),
        opt(&b.line3_disposition),
        code_span(&b.bundle_sha256),
    ];
    let mut page = format!("{MD_TITLE}\n\n> {COMMUNITY_PRIVACY_NOTICE}\n>\n> {COMMUNITY_LIMITATION}\n\n{MD_TABLE}\n");
    for (name, value) in FIELD_ROWS.iter().zip(values) {
        row(&mut page, name, &value);
    }
    let c = &b.redaction_counts;
    let counts = [
        c.ip_addresses,
        c.mac_addresses,
        c.user_paths,
        c.private_domains,
        c.email_addresses,
        c.credentials,
        c.known_names,
        c.site_terms,
        c.long_hex,
        c.timestamps,
        c.links_defanged,
        c.total(),
    ];
    page.push_str(&format!("\n{MD_REDACTIONS}\n"));
    for (name, n) in COUNT_ROWS.iter().zip(counts) {
        row(&mut page, name, &n.to_string());
    }
    page.push_str(&format!("\n{MD_CHECKLIST}\n\n"));
    for item in &b.review_checklist {
        page.push_str(&format!("- [ ] {item}\n"));
    }
    let fence = "`".repeat(longest_backtick_run(json).max(2) + 1);
    page.push_str(&format!("\n{MD_BUNDLE}\n\n{fence}json\n{json}\n{fence}\n\n{MD_FOOT}\n"));
    page
}

// ------------------------------------------------------------------- check

/// What every rendering says whatever the case is, longest first, for the check to put aside.
/// `compact`: the keys as a single-line JSON writes them (`"key":`, no blank), for a line of a
/// batch ([`build_community_batch_export`]).
fn own_words(bundle: &CommunityCaseBundle, compact: bool) -> Vec<String> {
    let mut own: Vec<String> = [
        COMMUNITY_CASE_SCHEMA,
        COMMUNITY_PRIVACY_NOTICE,
        COMMUNITY_LIMITATION,
        MD_TITLE,
        MD_TABLE,
        MD_REDACTIONS,
        MD_CHECKLIST,
        MD_BUNDLE,
        MD_FOOT,
    ]
    .into_iter()
    .chain(REVIEW_CHECKLIST)
    .chain(CommunityContributionKind::ALL.map(CommunityContributionKind::label))
    .chain(CommunityOwnerRuling::ALL.map(CommunityOwnerRuling::label))
    .map(str::to_owned)
    .chain(FIELD_ROWS.iter().chain(&COUNT_ROWS).map(|name| format!("| {name} | ")))
    // Pretty JSON writes a key, a colon and a blank; a value can only hold `\"key\"`.
    .chain(JSON_KEYS.iter().map(|key| if compact { format!("\"{key}\":") } else { format!("\"{key}\": ") }))
    .chain([bundle.case_pseudonym.clone(), bundle.bundle_sha256.clone()])
    .filter(|s| !s.is_empty())
    .collect();
    own.sort_by_key(|s| Reverse(s.len()));
    own
}

/// Read a rendered bundle, JSON or Markdown, as somebody else would receive it, with the checks
/// of [`sanitized_export::verify_sanitized_bytes`] and of this layer. Fails closed.
fn verify(rendered: &str, bundle: &CommunityCaseBundle, guard: &LeakGuard) -> Result<()> {
    verify_as(rendered, bundle, guard, false)
}

/// [`verify`], for a pretty rendering or (`compact`) one single-line JSON of a batch.
fn verify_as(rendered: &str, bundle: &CommunityCaseBundle, guard: &LeakGuard, compact: bool) -> Result<()> {
    verify_also(rendered, bundle, guard, compact, None).map(|_| ())
}

/// [`verify_as`] with `guard`, and with `also` whether the same rendering would pass
/// [`verify_as`] with `also` too: `false` where it would be refused. Refuses as [`verify_as`]
/// with `guard` does. What the check reads whatever the guard is read once for both.
fn verify_also(
    rendered: &str,
    bundle: &CommunityCaseBundle,
    guard: &LeakGuard,
    compact: bool,
    also: Option<&LeakGuard>,
) -> Result<bool> {
    let layer = layer()?;
    // Back to the markers the base check knows; a time marker is no name.
    let mut view = rendered.to_owned();
    for (base, shown) in MARKERS {
        if view.contains(shown) {
            view = view.replace(shown, if base == TIME_MARKER { " " } else { base });
        }
    }
    for own in own_words(bundle, compact) {
        if view.contains(own.as_str()) {
            view = view.replace(&own, " ");
        }
    }
    // Every opening angle bracket of a bundle is one of its markers. Anything else is markup
    // nobody made, and would make the base check read the bundle as a page.
    if view.contains('<') {
        return Err(reject(LEAK));
    }
    let passes_also = match also {
        None => sanitized_export::verify_sanitized_bytes(view.as_bytes(), guard).map(|()| true),
        Some(also) => sanitized_export::verify_sanitized_bytes_also(view.as_bytes(), guard, also),
    }
    .map_err(|_| reject(LEAK))?;
    let clear = sanitized_export::clear_text(&view).ok_or(reject(LEAK))?;
    if layer.leaks(&view) || layer.leaks(&clear) {
        return Err(reject(LEAK));
    }
    Ok(passes_also)
}

/// Check a rendered bundle made from `input` with `salt` once more, as a reader of it would. For
/// a bundle that was edited by hand after it was made, before it is posted.
pub fn verify_community_case(rendered: &str, input: &CommunityShareInput, salt: &[u8; 32]) -> Result<()> {
    let prepared = prepare(input, salt)?;
    verify(rendered, &prepared.bundle, &prepared.guard)
}

// ------------------------------------------------------------------- batch

/// Most cases in one community batch (owner direction, 2026-12-13: "up to 5k cases").
pub const MAX_COMMUNITY_BATCH_CASES: usize = 5_000;
/// The `schema` of a batch's first line.
pub const COMMUNITY_BATCH_SCHEMA: &str = "spudguard.community-case-batch.v1";
/// Most bytes of one batch's `.jsonl`, header included. Cases that would not fit are left out
/// and counted ([`CommunityBatchHeader::omitted_for_size_count`]), never cut.
pub const MAX_COMMUNITY_BATCH_BYTES: usize = 16 * 1024 * 1024;
/// How many case lines a preview shows after the header.
pub const COMMUNITY_BATCH_PREVIEW_CASES: usize = 3;
/// What every batch says it is.
pub const COMMUNITY_BATCH_NOTICE: &str = "Sanitized community case batch — one header line, then one sanitized community case per line. Private hostnames, IPs, MACs, user paths, emails and credentials removed. Review it before you share it.";
/// Account names every system has: never private to one site, so a case that mentions one its
/// own scrub did not know is not left out of a batch for it.
const COMMON_ACCOUNTS: [&str; 10] =
    ["root", "admin", "administrator", "system", "nobody", "guest", "daemon", "www-data", "user", "test"];
/// Room kept for the header line within [`MAX_COMMUNITY_BATCH_BYTES`].
const HEADER_ROOM: usize = 8 * 1024;

const BATCH_EMPTY: &str = "community_batch_empty";
const BATCH_TOO_MANY: &str = "community_batch_too_many";
const BATCH_INPUT: &str = "community_batch_input";
const BATCH_LEAK: &str = "community_batch_leak";
const BATCH_RULES: &str = "community_batch_rules";

/// One case of a batch: the same input a single community case takes.
pub type CommunityCaseInput = CommunityShareInput;

/// How many of each kind were replaced across a batch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityBatchScrubTotals {
    pub ip_addresses: u64,
    pub mac_addresses: u64,
    /// Keys, tokens, passwords and other secrets.
    pub secrets_and_keys: u64,
    /// Hosts and accounts of the cases, replaced by their pseudonyms.
    pub hosts_and_accounts: u64,
    pub home_paths: u64,
    pub private_domains: u64,
    pub email_addresses: u64,
    /// The site's own words and the caller's extra private terms.
    pub extra_terms: u64,
    pub long_hex: u64,
    pub exact_times: u64,
    pub links_defanged: u64,
    pub total: u64,
}

impl CommunityBatchScrubTotals {
    fn add(&mut self, c: &RedactionSummary) {
        let pairs = [
            (&mut self.ip_addresses, c.ip_addresses),
            (&mut self.mac_addresses, c.mac_addresses),
            (&mut self.secrets_and_keys, c.credentials),
            (&mut self.hosts_and_accounts, c.known_names),
            (&mut self.home_paths, c.user_paths),
            (&mut self.private_domains, c.private_domains),
            (&mut self.email_addresses, c.email_addresses),
            (&mut self.extra_terms, c.site_terms),
            (&mut self.long_hex, c.long_hex),
            (&mut self.exact_times, c.timestamps),
            (&mut self.links_defanged, c.links_defanged),
            (&mut self.total, c.total()),
        ];
        for (sum, n) in pairs {
            *sum = sum.saturating_add(n);
        }
    }
}

/// The first line of a batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityBatchHeader {
    pub schema: String,
    /// The `schema` of every other line.
    pub case_schema: String,
    pub privacy_notice: String,
    pub limitation: String,
    pub review_checklist: Vec<String>,
    /// Case lines that follow.
    pub case_count: usize,
    /// Cases left out because the leak check still found something private in them.
    pub skipped_leak_count: usize,
    /// Cases left out because their input could not be used (out of shape or over a limit).
    pub skipped_invalid_count: usize,
    /// Cases left out because the batch reached [`MAX_COMMUNITY_BATCH_BYTES`].
    pub omitted_for_size_count: usize,
    /// Which cases were asked for, as a code (`all`, `ruled`, `high_critical`, ...).
    pub filter: String,
    /// The UTC date the batch was made, `YYYY-MM-DD`; never a time of day.
    pub exported_day_utc: String,
    pub scrub_totals: CommunityBatchScrubTotals,
    /// One line about what was removed.
    pub redactions_summary: String,
}

/// A sanitized batch: NDJSON, a header line and one compact community case per line, each line
/// checked, and the whole checked once more as assembled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunityBatchExport {
    pub header: CommunityBatchHeader,
    /// The `.jsonl` file: every line ends with `\n`.
    pub jsonl: String,
    /// SHA-256 of [`Self::jsonl`]'s bytes, lowercase hex.
    pub batch_sha256: String,
    /// The header line and up to [`COMMUNITY_BATCH_PREVIEW_CASES`] case lines, for a person to read.
    pub preview_lines: Vec<String>,
    pub byte_len: usize,
}

impl CommunityBatchExport {
    pub fn case_count(&self) -> usize {
        self.header.case_count
    }

    pub fn skipped_leak_count(&self) -> usize {
        self.header.skipped_leak_count
    }
}

/// What a case's error means for a batch: left out for a leak, left out as unusable, or the
/// batch stops (the rules themselves failed).
enum Skip {
    Leak,
    Invalid,
}

fn skip_of(e: &crate::CasesError) -> Option<Skip> {
    match e.code() {
        LEAK | "sanitized_export_leak" => Some(Skip::Leak),
        INPUT | LIMIT | "sanitized_export_input" | "sanitized_export_limit" | "sanitized_export_salt" => Some(Skip::Invalid),
        _ => None,
    }
}

/// The batch's own words, longest first: what the check of a header puts aside.
fn header_own_words() -> Vec<String> {
    let keys = [
        "schema",
        "case_schema",
        "privacy_notice",
        "limitation",
        "review_checklist",
        "case_count",
        "skipped_leak_count",
        "skipped_invalid_count",
        "omitted_for_size_count",
        "filter",
        "exported_day_utc",
        "scrub_totals",
        "redactions_summary",
        "ip_addresses",
        "mac_addresses",
        "secrets_and_keys",
        "hosts_and_accounts",
        "home_paths",
        "private_domains",
        "email_addresses",
        "extra_terms",
        "long_hex",
        "exact_times",
        "links_defanged",
        "total",
    ];
    let mut own: Vec<String> = [COMMUNITY_BATCH_SCHEMA, COMMUNITY_CASE_SCHEMA, COMMUNITY_BATCH_NOTICE, COMMUNITY_LIMITATION]
        .into_iter()
        .chain(REVIEW_CHECKLIST)
        .map(str::to_owned)
        .chain(keys.iter().map(|k| format!("\"{k}\":")))
        .collect();
    own.sort_by_key(|s| Reverse(s.len()));
    own
}

/// A guard that knows no names: the pattern checks alone.
fn pattern_guard(salt: &[u8; 32]) -> Result<LeakGuard> {
    let blank = SanitizedExportInput { case_id: "community-batch".to_owned(), ..SanitizedExportInput::default() };
    LeakGuard::new(&blank, salt)
}

/// The header line, checked.
fn verify_header(line: &str, guard: &LeakGuard) -> Result<()> {
    let layer = layer()?;
    let mut view = line.to_owned();
    for own in header_own_words() {
        if view.contains(own.as_str()) {
            view = view.replace(&own, " ");
        }
    }
    if view.contains('<') || view.contains('\n') {
        return Err(reject(BATCH_LEAK));
    }
    sanitized_export::verify_sanitized_bytes(view.as_bytes(), guard).map_err(|_| reject(BATCH_LEAK))?;
    let clear = sanitized_export::clear_text(&view).ok_or(reject(BATCH_LEAK))?;
    if layer.leaks(&view) || layer.leaks(&clear) {
        return Err(reject(BATCH_LEAK));
    }
    Ok(())
}

/// Every name of every case of the batch, for the check that no case shows another's: hosts (and
/// their first label), accounts, the extra private terms and the raw case ids. Well-known
/// account names, short names, bare numbers and addresses are left to the pattern checks.
#[derive(Default)]
struct BatchNames {
    words: std::collections::BTreeSet<String>,
    /// Stored case ids (`evt-` and 64 lowercase hex digits), apart from the other words: one
    /// for every case, they would make the one expression thousands of words long.
    case_ids: HashSet<[u8; STORED_ID_LEN]>,
}

/// Bytes of a stored case id: `evt-` and 64 hex digits.
const STORED_ID_LEN: usize = 68;

/// `name` (lowercase) as a stored case id, when it is one.
fn stored_id(name: &str) -> Option<[u8; STORED_ID_LEN]> {
    let id: [u8; STORED_ID_LEN] = name.as_bytes().try_into().ok()?;
    let (head, digits) = id.split_at(4);
    (head == b"evt-" && digits.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(id)
}

impl BatchNames {
    fn add(&mut self, name: &str) {
        let name = name.trim().trim_start_matches('.').to_lowercase();
        let fine = name.chars().nth(sanitized_export::MIN_AUDITED_CHARS - 1).is_some()
            && name.chars().count() <= sanitized_export::MAX_NAME_CHARS
            && !name.bytes().all(|b| b.is_ascii_digit())
            && name.parse::<std::net::IpAddr>().is_err()
            && !COMMON_ACCOUNTS.contains(&name.as_str())
            && !name.chars().any(char::is_control);
        if fine {
            match stored_id(&name) {
                Some(id) => {
                    self.case_ids.insert(id);
                }
                None => {
                    self.words.insert(name);
                }
            }
        }
    }

    fn add_case(&mut self, input: &CommunityShareInput) {
        let e = &input.export;
        if let Some(host) = &e.host_label {
            self.add(host);
            if let Some((short, _)) = host.split_once('.') {
                self.add(short);
            }
        }
        for name in e.usernames.iter().chain(&input.extra_private_terms) {
            self.add(name);
        }
        self.add(&e.case_id);
    }

    /// What finds all of them, each standing alone (no letter, digit or `_` on either side).
    /// `None` when there are none.
    fn matcher(&self) -> Result<Option<BatchMatcher>> {
        if self.words.is_empty() && self.case_ids.is_empty() {
            return Ok(None);
        }
        let words = if self.words.is_empty() {
            None
        } else {
            let mut words: Vec<&String> = self.words.iter().collect();
            words.sort_by_key(|w| Reverse(w.len()));
            let any: Vec<String> = words.iter().map(|w| regex::escape(w)).collect();
            let pattern = format!(r"(?i)(?:^|{WORD_EDGE})(?:{})(?:$|{WORD_EDGE})", any.join("|"));
            let words = regex::RegexBuilder::new(&pattern)
                .size_limit(256 * 1024 * 1024)
                .dfa_size_limit(64 * 1024 * 1024)
                .build()
                .map_err(|_| reject(BATCH_RULES))?;
            Some(words)
        };
        let word_char = Regex::new(WORD_CHAR).map_err(|_| reject(BATCH_RULES))?;
        Ok(Some(BatchMatcher { words, case_ids: self.case_ids.clone(), word_char }))
    }
}

/// What may stand next to a name of the batch.
const WORD_EDGE: &str = r"[^\p{L}\p{N}_]";
/// What may not.
const WORD_CHAR: &str = r"[\p{L}\p{N}_]";

/// Finds a name of the batch where it stands alone. As one expression of every word would, with
/// the stored case ids found without one: `(?i)` makes their letters (`e`, `v`, `t`, `a` to `f`)
/// match only themselves in either ASCII case, so a byte search in any ASCII case finds exactly
/// what that expression found.
struct BatchMatcher {
    /// Every other word, as before.
    words: Option<Regex>,
    case_ids: HashSet<[u8; STORED_ID_LEN]>,
    /// [`WORD_CHAR`].
    word_char: Regex,
}

impl BatchMatcher {
    fn is_match(&self, text: &str) -> bool {
        self.words.as_ref().is_some_and(|w| w.is_match(text)) || self.shows_case_id(text)
    }

    /// A stored case id of the batch, in any ASCII case, stands alone in `text`.
    fn shows_case_id(&self, text: &str) -> bool {
        if self.case_ids.is_empty() {
            return false;
        }
        let bytes = text.as_bytes();
        bytes.windows(STORED_ID_LEN).enumerate().any(|(at, found)| {
            found.get(..4).is_some_and(|head| head.eq_ignore_ascii_case(b"evt-")) && {
                let mut id = [0u8; STORED_ID_LEN];
                id.copy_from_slice(found);
                id.make_ascii_lowercase();
                // Only ASCII is in the set: `at` and its end are where characters begin.
                self.case_ids.contains(&id)
                    && !self.word_at(text.get(..at), true)
                    && !self.word_at(text.get(at + STORED_ID_LEN..), false)
            }
        })
    }

    /// The character of `side` next to a name (its last, `before`; else its first) is a letter,
    /// a digit or `_`. A side that cannot be read is one.
    fn word_at(&self, side: Option<&str>, before: bool) -> bool {
        let Some(side) = side else { return true };
        let next = if before { side.chars().next_back() } else { side.chars().next() };
        next.is_some_and(|c| self.word_char.is_match(c.encode_utf8(&mut [0; 4])))
    }
}

/// What a case line says of itself (pseudonyms, markers, digests, keys and fixed texts), put
/// aside before it is searched for another case's names.
fn cross_view(line: &str, bundle: &CommunityCaseBundle) -> Result<String> {
    static OWN: OnceLock<Option<Regex>> = OnceLock::new();
    let own = OWN
        .get_or_init(|| Regex::new(r"\b(?:host|ip|user|case)-[0-9a-f]{8}\b|\b[0-9a-f]{64}\b|<[a-z-]+-redacted>").ok())
        .as_ref()
        .ok_or(reject(BATCH_RULES))?;
    let mut view = own.replace_all(line, " ").into_owned();
    for word in own_words(bundle, true) {
        if view.contains(word.as_str()) {
            view = view.replace(&word, " ");
        }
    }
    Ok(view)
}

/// Whether a case line shows a name of any case of the batch.
fn shows_batch_name(line: &str, bundle: &CommunityCaseBundle, names: Option<&BatchMatcher>) -> Result<bool> {
    let Some(names) = names else { return Ok(false) };
    let view = cross_view(line, bundle)?;
    if names.is_match(&view) {
        return Ok(true);
    }
    let clear = sanitized_export::clear_text(&view).ok_or(reject(BATCH_LEAK))?;
    Ok(names.is_match(&clear))
}

/// One case as one compact line, checked as that line with the case's own guard (its own names
/// and the batch's `shared` terms). Errors as [`prepare`] gives them. Also whether the line passes
/// the check with the batch's `guard` (the pattern checks alone), which the assembled batch must
/// pass ([`verify_batch`]): read once for both.
fn case_line(
    input: &CommunityShareInput,
    shared: &SharedTerms,
    salt: &[u8; 32],
    guard: &LeakGuard,
) -> Result<(String, CommunityCaseBundle, bool)> {
    let prepared = prepare_with(input, Some(shared), salt, false)?;
    let line = serde_json::to_string(&prepared.bundle).map_err(|_| reject(INPUT))?;
    if line.contains('\n') {
        return Err(reject(LEAK));
    }
    let passes_batch = verify_also(&line, &prepared.bundle, &prepared.guard, true, Some(guard))?;
    Ok((line, prepared.bundle, passes_batch))
}

/// Read an assembled batch once more as a receiver would, line by line: the header with the
/// pattern checks, every case line with the pattern checks and the check against every name of
/// the batch. Fails closed.
///
/// `checked`: when `Some(expected)`, the exact original assembled lines by position that passed
/// both checks with this `guard` and `names` ([`build_community_batch_export`]; `None` at a
/// position marks a line that failed its pattern check). Positional byte equality is enforced
/// fail-closed: any failed, modified, substituted or reordered line is refused even if it is
/// individually clean (Astra R11 P2). When `None`, every line is scanned in full.
fn verify_batch(
    jsonl: &str,
    header: &CommunityBatchHeader,
    guard: &LeakGuard,
    names: Option<&BatchMatcher>,
    checked: Option<&[Option<&str>]>,
) -> Result<()> {
    if jsonl.len() > MAX_COMMUNITY_BATCH_BYTES || !jsonl.ends_with('\n') {
        return Err(reject(BATCH_LEAK));
    }
    let mut lines = jsonl.lines();
    let first = lines.next().ok_or(reject(BATCH_LEAK))?;
    let read: CommunityBatchHeader = serde_json::from_str(first).map_err(|_| reject(BATCH_LEAK))?;
    if &read != header || read.schema != COMMUNITY_BATCH_SCHEMA {
        return Err(reject(BATCH_LEAK));
    }
    verify_header(first, guard)?;
    let mut count = 0usize;
    for (at, line) in lines.enumerate() {
        let bundle: CommunityCaseBundle = serde_json::from_str(line).map_err(|_| reject(BATCH_LEAK))?;
        if bundle.schema != COMMUNITY_CASE_SCHEMA {
            return Err(reject(BATCH_LEAK));
        }
        match checked {
            Some(expected) => match expected.get(at).copied().flatten() {
                Some(exact) if exact == line => {}
                _ => return Err(reject(BATCH_LEAK)),
            },
            None => {
                verify_as(line, &bundle, guard, true).map_err(|_| reject(BATCH_LEAK))?;
                if shows_batch_name(line, &bundle, names)? {
                    return Err(reject(BATCH_LEAK));
                }
            }
        }
        count += 1;
    }
    if count != header.case_count {
        return Err(reject(BATCH_LEAK));
    }
    if checked.is_some_and(|expected| expected.len() != count) {
        return Err(reject(BATCH_LEAK));
    }
    Ok(())
}

/// Sanitize up to [`MAX_COMMUNITY_BATCH_CASES`] cases as one batch to share.
///
/// - `cases`: the cases, newest first as the caller chose them. None refuses
///   (`community_batch_empty`), more than [`MAX_COMMUNITY_BATCH_CASES`] refuses
///   (`community_batch_too_many`).
/// - `extra_private_terms`: words to strip from every case, besides each case's own (at most
///   [`MAX_PRIVATE_TERMS`], and as many again of each case's own). They are made into names and
///   a guard once for the whole batch; every case is scrubbed and checked with them.
/// - `filter`: which cases were asked for, a code (`[a-z_]{1,32}`), shown in the header.
/// - `exported_unix`: now; only its UTC date is shown.
/// - `batch_salt`: random and new for every batch, shared by its cases: one machine reads as one
///   `host-` pseudonym across the batch, and two batches cannot be linked. All zeros is refused.
///
/// Every case goes through the single-case scrub and check ([`build_community_case`]) and is
/// checked again as its own compact line. A case that still leaks, or that shows a name of
/// another case of the batch, is left out and counted (`skipped_leak_count`); it is never
/// included. The assembled `.jsonl` is read once more, as a whole, before it is returned.
pub fn build_community_batch_export<I>(
    cases: I,
    extra_private_terms: &[String],
    filter: &str,
    exported_unix: i64,
    batch_salt: &[u8; 32],
) -> Result<CommunityBatchExport>
where
    I: IntoIterator<Item = CommunityCaseInput>,
{
    let filter_ok = (1..=32).contains(&filter.len()) && filter.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    let terms_ok = extra_private_terms.len() <= MAX_PRIVATE_TERMS
        && extra_private_terms.iter().all(|t| t.chars().nth(sanitized_export::MAX_NAME_CHARS).is_none() && !t.chars().any(char::is_control));
    if !filter_ok || !terms_ok || batch_salt.iter().all(|b| *b == 0) {
        return Err(reject(BATCH_INPUT));
    }
    let exported_day_utc = utc_date(exported_unix).ok_or(reject(BATCH_INPUT))?;
    let guard = pattern_guard(batch_salt)?;
    // Once for the batch, not once for every case.
    let shared: Vec<String> = extra_private_terms.iter().filter_map(|t| private_term(t)).collect();
    let shared = SharedTerms::new(&shared, batch_salt).map_err(|_| reject(BATCH_INPUT))?;
    let mut names = BatchNames::default();
    for term in extra_private_terms {
        names.add(term);
    }
    let (mut seen, mut skipped_leak, mut skipped_invalid, mut omitted, mut bytes) = (0usize, 0usize, 0usize, 0usize, HEADER_ROOM);
    let cases = cases.into_iter();
    // A list that says it is too long is refused before any case is read.
    if cases.size_hint().0 > MAX_COMMUNITY_BATCH_CASES {
        return Err(reject(BATCH_TOO_MANY));
    }
    let mut built: Vec<(String, CommunityCaseBundle, bool)> = Vec::new();
    for input in cases {
        seen += 1;
        if seen > MAX_COMMUNITY_BATCH_CASES {
            return Err(reject(BATCH_TOO_MANY));
        }
        names.add_case(&input);
        if bytes >= MAX_COMMUNITY_BATCH_BYTES {
            omitted += 1;
            continue;
        }
        match case_line(&input, &shared, batch_salt, &guard) {
            Ok((line, bundle, passes_batch)) => {
                if bytes + line.len() + 1 > MAX_COMMUNITY_BATCH_BYTES {
                    // Full: this case and every later one are left out, never cut.
                    bytes = MAX_COMMUNITY_BATCH_BYTES;
                    omitted += 1;
                    continue;
                }
                bytes += line.len() + 1;
                built.push((line, bundle, passes_batch));
            }
            Err(e) => match skip_of(&e) {
                Some(Skip::Leak) => skipped_leak += 1,
                Some(Skip::Invalid) => skipped_invalid += 1,
                None => return Err(e),
            },
        }
    }
    if seen == 0 {
        return Err(reject(BATCH_EMPTY));
    }
    // No case may show a name of another case of the batch, which its own scrub did not know.
    let matcher = names.matcher()?;
    let mut lines = Vec::with_capacity(built.len());
    // Which of them have passed both checks of the assembled batch already.
    let mut passed = Vec::with_capacity(built.len());
    let mut totals = CommunityBatchScrubTotals::default();
    for (line, bundle, passes_batch) in built {
        if shows_batch_name(&line, &bundle, matcher.as_ref())? {
            skipped_leak += 1;
            continue;
        }
        totals.add(&bundle.redaction_counts);
        lines.push(line);
        passed.push(passes_batch);
    }
    let header = CommunityBatchHeader {
        schema: COMMUNITY_BATCH_SCHEMA.to_owned(),
        case_schema: COMMUNITY_CASE_SCHEMA.to_owned(),
        privacy_notice: COMMUNITY_BATCH_NOTICE.to_owned(),
        limitation: COMMUNITY_LIMITATION.to_owned(),
        review_checklist: REVIEW_CHECKLIST.iter().map(|s| (*s).to_owned()).collect(),
        case_count: lines.len(),
        skipped_leak_count: skipped_leak,
        skipped_invalid_count: skipped_invalid,
        omitted_for_size_count: omitted,
        filter: filter.to_owned(),
        exported_day_utc,
        scrub_totals: totals,
        redactions_summary: format!(
            "{} value(s) replaced across {} case(s); {} case(s) left out by the leak check, {} unusable, {} over the size limit",
            totals.total,
            lines.len(),
            skipped_leak,
            skipped_invalid,
            omitted
        ),
    };
    let header_line = serde_json::to_string(&header).map_err(|_| reject(BATCH_INPUT))?;
    verify_header(&header_line, &guard)?;
    let mut jsonl = String::with_capacity(header_line.len() + 1 + lines.iter().map(|l| l.len() + 1).sum::<usize>());
    jsonl.push_str(&header_line);
    jsonl.push('\n');
    for line in &lines {
        jsonl.push_str(line);
        jsonl.push('\n');
    }
    // The whole, once more, as somebody else would receive it. A line that would not pass the
    // pattern checks is read in full there, and refuses the batch, as it always did.
    let checked: Vec<Option<&str>> =
        lines.iter().zip(&passed).map(|(line, ok)| ok.then_some(line.as_str())).collect();
    verify_batch(&jsonl, &header, &guard, matcher.as_ref(), Some(&checked))?;
    let batch_sha256 = hex::encode(Sha256::digest(jsonl.as_bytes()));
    let preview_lines = std::iter::once(header_line).chain(lines.into_iter().take(COMMUNITY_BATCH_PREVIEW_CASES)).collect();
    Ok(CommunityBatchExport { byte_len: jsonl.len(), header, jsonl, batch_sha256, preview_lines })
}

#[cfg(test)]
#[path = "community_share_tests.rs"]
mod tests;
