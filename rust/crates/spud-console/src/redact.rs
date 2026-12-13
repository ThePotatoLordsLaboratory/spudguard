//! Text redaction for sanitized console output: the printable export
//! ([`crate::printable_export`]), the integration inventory
//! ([`crate::integration_inventory`]), the producer's text on the other opt-in pages
//! ([`crate::opt_in`], through [`shown`]) and the same text in the overview JSON
//! ([`crate::api::Api::public_overview`], through [`redact_json`]).
//!
//! Each pass looks for one kind of sensitive text and replaces every match with a fixed marker
//! (`[redacted-ip]`, `[redacted-secret]`, ...), counting each replacement in a [`Tally`]. The
//! passes run in a fixed order, keys and secrets first, so a later pass never sees half of an
//! earlier match. Markers contain no digits, dots, colons, slashes or `@`, so no later pass can
//! match a marker.
//!
//! What is found:
//! - PEM blocks (`-----BEGIN ...`), OpenSSH public or private key blobs;
//! - user information in a URL (`scheme://user:pass@`);
//! - `Bearer` and `Basic` credentials;
//! - `key=value` and `key: value` pairs whose key names a secret (token, secret, password, key,
//!   auth, cookie, session, jwt, signature, ...), also with a quoted key (`"password": "x"`), a
//!   bracketed key (`auth[secret]=x`) or a quoted value with spaces (`password="a b c"`);
//! - well-known token shapes (GitHub, GitLab, Slack, cloud access keys, JWTs);
//! - e-mail addresses, MAC addresses, IPv6 and IPv4 literals (any range, with a prefix length);
//! - internal host names (`localhost`, `.local`, `.lan`, `.internal`, `.home.arpa`, ...);
//! - absolute host paths (`/a/b`, `~/a`, `C:\a`, `file:///a`).
//!
//! It is a conservative filter, not a proof: text it does not recognise passes through. Over-
//! redaction (a version string that looks like an IPv4 address) is accepted; that is the safe
//! direction. Hidden and control characters are removed first, so they cannot split a match.
//!
//! Pure: no I/O, clocks or allocation beyond the output. No indexing that can panic.

pub use crate::views::is_hidden_char;

/// Whether `s` shows nothing: no character that is neither white space nor hidden (zero-width
/// characters, direction marks, controls, ...). Such text counts as blank wherever text is
/// required.
pub fn visibly_blank(s: &str) -> bool {
    !s.chars().any(|c| !c.is_whitespace() && !is_hidden_char(c))
}

/// The kind of text a marker replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Private key material or a key blob.
    Key,
    /// A credential, token or secret value.
    Secret,
    /// An e-mail address.
    Email,
    /// A MAC address.
    Mac,
    /// An IPv4 or IPv6 literal.
    Ip,
    /// An internal host name.
    Host,
    /// An absolute host path.
    Path,
}

impl Kind {
    /// The marker that replaces the text.
    pub const fn marker(self) -> &'static str {
        match self {
            Kind::Key => "[redacted-key]",
            Kind::Secret => "[redacted-secret]",
            Kind::Email => "[redacted-email]",
            Kind::Mac => "[redacted-mac]",
            Kind::Ip => "[redacted-ip]",
            Kind::Host => "[redacted-host]",
            Kind::Path => "[redacted-path]",
        }
    }
}

/// Replacements made, by kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tally {
    /// Key material.
    pub key: u32,
    /// Credentials and secrets.
    pub secret: u32,
    /// E-mail addresses.
    pub email: u32,
    /// MAC addresses.
    pub mac: u32,
    /// IP literals.
    pub ip: u32,
    /// Internal host names.
    pub host: u32,
    /// Host paths.
    pub path: u32,
}

impl Tally {
    fn add(&mut self, kind: Kind) {
        let slot = match kind {
            Kind::Key => &mut self.key,
            Kind::Secret => &mut self.secret,
            Kind::Email => &mut self.email,
            Kind::Mac => &mut self.mac,
            Kind::Ip => &mut self.ip,
            Kind::Host => &mut self.host,
            Kind::Path => &mut self.path,
        };
        *slot = slot.saturating_add(1);
    }

    /// Every replacement made.
    pub fn total(&self) -> u32 {
        [self.key, self.secret, self.email, self.mac, self.ip, self.host, self.path].iter().fold(0u32, |a, b| a.saturating_add(*b))
    }

    /// The kinds with at least one replacement, with their counts, in a fixed order.
    pub fn by_kind(&self) -> Vec<(&'static str, u32)> {
        [
            ("key material", self.key),
            ("secrets", self.secret),
            ("e-mail addresses", self.email),
            ("MAC addresses", self.mac),
            ("IP addresses", self.ip),
            ("internal host names", self.host),
            ("host paths", self.path),
        ]
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .collect()
    }
}

/// One match: keep the first `keep` characters, replace the rest of `len` with the marker.
struct Hit {
    keep: usize,
    len: usize,
    kind: Kind,
}

type Matcher = fn(&[char], usize) -> Option<Hit>;

/// A pass of [`redact`] but the host paths, with what it needs to begin at a place: one of the
/// ASCII characters of its set ([`ascii_set`]) there, and, unless it may begin inside a word, no
/// ASCII letter, digit or `_` right before. A pass answers no wherever these do not hold, so
/// [`finds_beyond_paths`] does not ask it there (Wave 39N).
struct Pass {
    matcher: Matcher,
    starts: u128,
    inside_words: bool,
    /// A character the text must hold somewhere for the pass to match at all.
    needs: Option<char>,
}

/// The ASCII characters of `chars`, as a set of bits.
const fn ascii_set(chars: &[u8]) -> u128 {
    let mut set = 0u128;
    let mut rest = chars;
    while let Some((c, more)) = rest.split_first() {
        set |= 1u128 << *c;
        rest = more;
    }
    set
}

const DIGITS: u128 = ascii_set(b"0123456789");
const HEX: u128 = DIGITS | ascii_set(b"abcdefABCDEF");
const ALNUM: u128 = DIGITS | ascii_set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");

/// Every pass but the last, in order. Where each begins, from its own code: `pem` at `-----BEGIN `
/// and `userinfo` at `://`, both wherever they are; and, never right after a word character,
/// `ssh` at a key type (`s`, `e`) or blob (`A`), `bearer` at `bearer` or `basic` in any case,
/// `key_value` at a key's name, `token_shape` at a known prefix (`g`, `x`, `s`, `A`) or a JWT
/// (`e`), `email` at an address's local part, `mac` and `ipv6` at a hex digit (`ipv6` at `:` too),
/// `ipv4` at a digit or `.`, `internal_host` at a name's letter, digit, `.` or `-`. An address
/// needs its `@`.
const BEYOND_PATHS: [Pass; 11] = [
    Pass { matcher: pem, starts: ascii_set(b"-"), inside_words: true, needs: None },
    Pass { matcher: ssh, starts: ascii_set(b"seA"), inside_words: false, needs: None },
    Pass { matcher: userinfo, starts: ascii_set(b":"), inside_words: true, needs: None },
    Pass { matcher: bearer, starts: ascii_set(b"bB"), inside_words: false, needs: None },
    Pass { matcher: key_value, starts: ALNUM | ascii_set(b"_-."), inside_words: false, needs: None },
    Pass { matcher: token_shape, starts: ascii_set(b"gxsAe"), inside_words: false, needs: None },
    Pass { matcher: email, starts: ALNUM | ascii_set(b"._%+-"), inside_words: false, needs: Some('@') },
    Pass { matcher: mac, starts: HEX, inside_words: false, needs: None },
    Pass { matcher: ipv6, starts: HEX | ascii_set(b":"), inside_words: false, needs: None },
    Pass { matcher: ipv4, starts: DIGITS | ascii_set(b"."), inside_words: false, needs: None },
    Pass { matcher: internal_host, starts: ALNUM | ascii_set(b".-"), inside_words: false, needs: None },
];

/// For each ASCII character, the passes of [`BEYOND_PATHS`] that can begin at it, as bits
/// (bit `k` for pass `k`); and those of them that can begin inside a word.
const STARTS: ([u16; 128], u16) = {
    let mut table = [0u16; 128];
    let mut inside = 0u16;
    let mut k = 0;
    while k < BEYOND_PATHS.len() {
        // Evaluated while compiling: an index out of range here is a build error, never a panic.
        #[allow(clippy::indexing_slicing)]
        let pass = &BEYOND_PATHS[k];
        if pass.inside_words {
            inside |= 1 << k;
        }
        let mut c = 0;
        while c < 128 {
            if pass.starts & (1u128 << c) != 0 {
                #[allow(clippy::indexing_slicing)]
                {
                    table[c] |= 1 << k;
                }
            }
            c += 1;
        }
        k += 1;
    }
    (table, inside)
};
const _: () = assert!(BEYOND_PATHS.len() <= 16, "STARTS holds a pass a bit in a u16");

/// Every pass, in order: those of [`BEYOND_PATHS`], then the host paths.
const ALL: [Matcher; 12] = {
    let [a, b, c, d, e, f, g, h, i, j, k] = BEYOND_PATHS;
    [a.matcher, b.matcher, c.matcher, d.matcher, e.matcher, f.matcher, g.matcher, h.matcher, i.matcher, j.matcher, k.matcher, host_path]
};

/// Redact `text`, counting each replacement in `tally`.
pub fn redact(text: &str, tally: &mut Tally) -> String {
    run_passes(text, tally, &ALL)
}

/// `raw` ready to draw: redacted if it holds anything [`redact`] would replace, then made safe and
/// cut at `limit` ([`crate::views::safe_text`]). Text with nothing to redact keeps the visible
/// marks of its hidden characters.
pub fn shown(raw: &str, limit: usize) -> String {
    let mut tally = Tally::default();
    let redacted = redact(raw, &mut tally);
    crate::views::safe_text(if tally.total() > 0 { &redacted } else { raw }, limit)
}

/// Private Line 3 advice only. Keep the endpoints and paths the owner needs to investigate.
/// Exports and other sanitized views must continue to use [`redact`] or [`shown`].
pub fn redact_secrets_only(input: &str) -> String {
    const SECRETS: &[Matcher] = &[pem, ssh, userinfo, line3_auth, key_value, token_shape, line3_token, secret_blob];
    run_passes(input, &mut Tally::default(), SECRETS)
}

/// Scrub before cutting so a partial credential cannot escape recognition. Count the
/// ellipsis inside the display budget, even for a one-character limit.
pub fn shown_secrets_only(input: &str, max_chars: usize) -> String {
    let redacted = redact_secrets_only(input);
    let mut shown = crate::validate::clean_text(&redacted, max_chars);
    if shown.len() < redacted.len() && max_chars > 0 {
        shown.pop();
        shown.push('…');
    }
    shown
}

/// Redact every text in a JSON value, in place; text with nothing to redact is left as it is. Member
/// names are left alone: the callers' documents have only names of their schema. The nesting is the
/// caller's to bound (they parse with a depth limit).
pub fn redact_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => {
            let mut tally = Tally::default();
            let redacted = redact(text, &mut tally);
            if tally.total() > 0 {
                *text = redacted;
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(redact_json),
        serde_json::Value::Object(members) => members.values_mut().for_each(redact_json),
        _ => {}
    }
}

/// Whether a link holds anything [`redact`] would replace, besides its own path (a local link is
/// a path by design).
pub fn sensitive_in_link(link: &str) -> bool {
    finds_beyond_paths(link)
}

/// Whether [`redact`] would replace anything in `text` but a host path: key material, a
/// credential, an e-mail address, a MAC, an IP literal or an internal host name (Wave 39N).
///
/// The same passes as [`redact`] in the same order over the same cleaned text, stopping at the
/// first match, and nothing is built. That is exact, not an approximation: a pass that matches
/// nothing hands on the text it was given unchanged, so until the first match every pass reads
/// exactly what it reads inside [`redact`]; and the host path pass, which runs last there, can
/// change nothing that is counted here.
///
/// Whether some pass matches is the same question in any order, so the text is read once, place
/// by place, and each pass is asked only where it can begin ([`BEYOND_PATHS`]).
pub fn finds_beyond_paths(text: &str) -> bool {
    let chars = cleaned(text);
    let (table, inside) = STARTS;
    // The passes the text can match at all: those that need a character it holds, and the rest.
    let asked = BEYOND_PATHS.iter().enumerate().fold(0u16, |set, (k, p)| if p.needs.is_none_or(|c| chars.contains(&c)) { set | 1 << k } else { set });
    let mut in_word = false;
    for (i, c) in chars.iter().enumerate() {
        let mut here = table.get(*c as usize).copied().unwrap_or(0) & asked;
        if in_word {
            here &= inside;
        }
        while here != 0 {
            let k = here.trailing_zeros() as usize;
            if BEYOND_PATHS.get(k).is_some_and(|p| hit_at(&chars, p.matcher, i).is_some()) {
                return true;
            }
            here &= here - 1;
        }
        in_word = c.is_ascii_alphanumeric() || *c == '_';
    }
    false
}

/// Line breaks and tabs become spaces; other hidden or control characters go, so a zero-width
/// character cannot split an address or a key.
fn cleaned(text: &str) -> Vec<char> {
    let mut chars = Vec::with_capacity(text.len());
    chars.extend(text.chars().filter_map(|c| match c {
        '\n' | '\r' | '\t' => Some(' '),
        c if is_hidden_char(c) => None,
        c => Some(c),
    }));
    chars
}

fn run_passes(text: &str, tally: &mut Tally, passes: &[Matcher]) -> String {
    let mut chars = cleaned(text);
    for pass in passes {
        chars = run(&chars, *pass, tally);
    }
    chars.into_iter().collect()
}

/// The match `matcher` makes at `i`, when it replaces something and stays inside the text.
fn hit_at(chars: &[char], matcher: Matcher, i: usize) -> Option<Hit> {
    matcher(chars, i).filter(|h| h.len > h.keep && i.saturating_add(h.len) <= chars.len())
}

fn run(chars: &[char], matcher: Matcher, tally: &mut Tally) -> Vec<char> {
    let mut out = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        match hit_at(chars, matcher, i) {
            Some(hit) => {
                out.extend_from_slice(chars.get(i..i + hit.keep).unwrap_or(&[]));
                out.extend(hit.kind.marker().chars());
                tally.add(hit.kind);
                i += hit.len;
            }
            None => {
                if let Some(c) = chars.get(i) {
                    out.push(*c);
                }
                i += 1;
            }
        }
    }
    out
}

// ------------------------------------------------------------------ helpers

fn at(chars: &[char], i: usize) -> Option<char> {
    chars.get(i).copied()
}

fn prev(chars: &[char], i: usize) -> Option<char> {
    i.checked_sub(1).and_then(|j| at(chars, j))
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn starts_with(chars: &[char], i: usize, pat: &str) -> bool {
    pat.chars().enumerate().all(|(k, p)| at(chars, i + k) == Some(p))
}

fn starts_with_ci(chars: &[char], i: usize, pat: &str) -> bool {
    pat.chars().enumerate().all(|(k, p)| at(chars, i + k).is_some_and(|c| c.eq_ignore_ascii_case(&p)))
}

fn run_len(chars: &[char], i: usize, pred: impl Fn(char) -> bool) -> usize {
    chars.get(i..).map_or(0, |rest| rest.iter().take_while(|c| pred(**c)).count())
}

fn find(chars: &[char], from: usize, pat: &str) -> Option<usize> {
    (from..chars.len()).find(|&j| starts_with(chars, j, pat))
}

fn text(chars: &[char], i: usize, len: usize) -> String {
    chars.get(i..i.saturating_add(len)).unwrap_or(&[]).iter().collect()
}

fn is_b64(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='
}

/// Whether a key (as in `key=value`) names a secret. Shared with the link check of
/// [`crate::integration_inventory`].
///
/// The key is cut into segments at `_`, `-`, `.`, `[` and `]` (empty segments skipped). A term
/// that always names a credential counts in any segment (`session_id`, `api_token_v2`,
/// `auth[secret]`, `token[0]`); a short or ambiguous one (`key`, `auth`, `pass`, `sid`, ...)
/// counts only as the last segment of the key or of a bracketed part (`api_key`, `user[pass]`).
/// A segment ending in an unambiguous term (`accesstoken`, `xsrfcookie`) also counts.
pub fn secret_key(key: &str) -> bool {
    secret_lowercase_key(&key.to_ascii_lowercase())
}

/// [`secret_key`] of a key already in ASCII lowercase.
fn secret_lowercase_key(key: &str) -> bool {
    const ANY_SEGMENT: [&str; 19] = [
        "token", "secret", "password", "passwd", "passphrase", "apikey", "credential", "credentials", "cookie", "session",
        "jwt", "bearer", "signature", "psk", "authorization", "sessid", "sessionid", "jsessionid", "phpsessid",
    ];
    const LAST_SEGMENT: [&str; 6] = ["key", "auth", "pass", "pwd", "sig", "sid"];
    const ENDINGS: [&str; 9] = ["token", "secret", "password", "passwd", "passphrase", "apikey", "credential", "credentials", "cookie"];
    let segments = || key.split(['_', '-', '.', '[', ']']).filter(|s| !s.is_empty());
    if segments().any(|s| ANY_SEGMENT.contains(&s) || ENDINGS.iter().any(|e| s.ends_with(e))) {
        return true;
    }
    // The last segment of the key before any bracket, and of each bracketed part.
    let mut parts = key.split('[');
    let base = parts.next().unwrap_or("");
    let bracketed = parts.map(|p| p.split(']').next().unwrap_or(""));
    std::iter::once(base)
        .chain(bracketed)
        .filter_map(|part| part.rsplit(['_', '-', '.']).find(|s| !s.is_empty()))
        .any(|last| LAST_SEGMENT.contains(&last))
}

// ------------------------------------------------------------------ passes

fn pem(chars: &[char], i: usize) -> Option<Hit> {
    if !starts_with(chars, i, "-----BEGIN ") {
        return None;
    }
    let end = match find(chars, i + 11, "-----END ") {
        Some(j) => find(chars, j + 9, "-----").map_or(chars.len(), |k| k + 5),
        None => chars.len(),
    };
    Some(Hit { keep: 0, len: end - i, kind: Kind::Key })
}

fn ssh(chars: &[char], i: usize) -> Option<Hit> {
    const TYPES: [&str; 7] = [
        "ssh-rsa", "ssh-ed25519", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
    ];
    const BLOBS: [&str; 4] = ["AAAAB3NzaC1", "AAAAC3NzaC1", "AAAAE2VjZHNh", "AAAAGnNrLXNzaC1"];
    // Every type starts with `s` or `e`, every blob with `A`.
    if !matches!(at(chars, i), Some('s' | 'e' | 'A')) || prev(chars, i).is_some_and(|c| is_word(c) || c == '-') {
        return None;
    }
    for t in TYPES {
        if starts_with(chars, i, t) {
            let j = i + t.len();
            let spaces = run_len(chars, j, |c| c == ' ');
            let blob = run_len(chars, j + spaces, is_b64);
            if spaces > 0 && blob >= 16 {
                return Some(Hit { keep: 0, len: t.len() + spaces + blob, kind: Kind::Key });
            }
        }
    }
    if BLOBS.iter().any(|b| starts_with(chars, i, b)) {
        let blob = run_len(chars, i, is_b64);
        if blob >= 32 {
            return Some(Hit { keep: 0, len: blob, kind: Kind::Key });
        }
    }
    None
}

fn userinfo(chars: &[char], i: usize) -> Option<Hit> {
    if !starts_with(chars, i, "://") {
        return None;
    }
    let j = i + 3;
    let authority = run_len(chars, j, |c| !matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>' | ' '));
    let at_sign = (0..authority).rev().find(|k| at(chars, j + k) == Some('@'))?;
    (at_sign > 0).then_some(Hit { keep: 3, len: 3 + at_sign, kind: Kind::Secret })
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '+' | '/' | '=')
}

fn bearer(chars: &[char], i: usize) -> Option<Hit> {
    if prev(chars, i).is_some_and(is_word) {
        return None;
    }
    for (scheme, basic) in [("bearer", false), ("basic", true)] {
        if !starts_with_ci(chars, i, scheme) {
            continue;
        }
        let j = i + scheme.len();
        let spaces = run_len(chars, j, |c| c == ' ');
        let token = run_len(chars, j + spaces, is_token_char);
        let looks_encoded = || text(chars, j + spaces, token).chars().any(|c| c.is_ascii_digit() || c == '=');
        if spaces > 0 && token >= 8 && (!basic || looks_encoded()) {
            return Some(Hit { keep: scheme.len() + spaces, len: scheme.len() + spaces + token, kind: Kind::Secret });
        }
    }
    None
}

/// The most characters a quoted secret value may span before the scan stops.
const MAX_QUOTED_VALUE: usize = 256;

/// The length of a quoted value starting at `j` (just after its opening `quote`): up to the
/// matching closing quote, skipping backslash escapes (`\"`), stopping before `<` or `>` or at
/// [`MAX_QUOTED_VALUE`]. Line breaks are already spaces here, so a value that runs over lines is
/// taken whole (the safe direction).
fn quoted_len(chars: &[char], j: usize, quote: char) -> usize {
    let mut n = 0;
    while n < MAX_QUOTED_VALUE {
        match at(chars, j + n) {
            None | Some('<' | '>') => break,
            Some(c) if c == quote => break,
            Some('\\') if at(chars, j + n + 1).is_some_and(|c| c != '<' && c != '>') => n += 2,
            Some(_) => n += 1,
        }
    }
    n.min(MAX_QUOTED_VALUE)
}

fn key_value(chars: &[char], i: usize) -> Option<Hit> {
    if prev(chars, i).is_some_and(|c| is_word(c) || matches!(c, '-' | '.')) || matches!(at(chars, i), Some('[' | ']')) {
        return None;
    }
    let key = run_len(chars, i, |c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']'));
    // Every name `secret_key` knows has at least three characters.
    if !(3..=64).contains(&key) {
        return None;
    }
    let mut j = i + key;
    // A quoted key (`"password": ...`, `'secret': ...`): step over its closing quote.
    if let Some(q @ ('"' | '\'')) = prev(chars, i)
        && at(chars, j) == Some(q)
    {
        j += 1;
    }
    j += run_len(chars, j, |c| c == ' ');
    // The separator is looked at before the name is read: both must be there, and the
    // separator costs nothing to look at.
    if !matches!(at(chars, j), Some('=' | ':')) || !secret_key_at(chars, i, key) {
        return None;
    }
    j += 1;
    j += run_len(chars, j, |c| c == ' ');
    let value = match at(chars, j) {
        Some(q @ ('"' | '\'')) => {
            j += 1;
            quoted_len(chars, j, q)
        }
        _ => run_len(chars, j, |c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '&' | ';' | ',' | '<' | '>' | ')')),
    };
    let shown = text(chars, j, value).to_ascii_lowercase();
    // Already a marker, or a scheme word the bearer pass handled.
    let scheme = ["bearer", "basic"].iter().any(|s| shown == *s || shown.strip_prefix(s).is_some_and(|r| r.starts_with(' ')));
    if value == 0 || shown.starts_with("[redacted-") || scheme {
        return None;
    }
    Some(Hit { keep: j - i, len: j - i + value, kind: Kind::Secret })
}

/// [`secret_key`] of the `len` characters at `i` (at most 64, of ASCII letters, digits, `_`,
/// `-`, `.`, `[` and `]`), lowercased into a buffer on the stack instead of two new strings.
fn secret_key_at(chars: &[char], i: usize, len: usize) -> bool {
    let mut buf = [0u8; 64];
    let (Some(key), Some(out)) = (chars.get(i..i + len), buf.get_mut(..len)) else { return false };
    if !key.iter().all(char::is_ascii) {
        return secret_key(&text(chars, i, len));
    }
    for (b, c) in out.iter_mut().zip(key) {
        *b = c.to_ascii_lowercase() as u8;
    }
    std::str::from_utf8(out).is_ok_and(secret_lowercase_key)
}

fn token_shape(chars: &[char], i: usize) -> Option<Hit> {
    const PREFIXES: [&str; 16] = [
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "sk-ant-",
        "sk_live_", "sk_test_", "AKIA", "ASIA",
    ];
    // Every prefix starts with `g`, `x`, `s` or `A`, a JWT with `e`.
    if !matches!(at(chars, i), Some('g' | 'x' | 's' | 'A' | 'e')) || prev(chars, i).is_some_and(|c| is_word(c) || c == '-') {
        return None;
    }
    if PREFIXES.iter().any(|p| starts_with(chars, i, p)) {
        let word = run_len(chars, i, |c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if word >= 16 {
            return Some(Hit { keep: 0, len: word, kind: Kind::Secret });
        }
    }
    if starts_with(chars, i, "eyJ") {
        let jwt = run_len(chars, i, |c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        if jwt >= 20 && text(chars, i, jwt).matches('.').count() >= 2 {
            return Some(Hit { keep: 0, len: jwt, kind: Kind::Secret });
        }
    }
    None
}

// Also cover short Bearer values and Basic credentials without digits or padding.
fn line3_auth(chars: &[char], i: usize) -> Option<Hit> {
    if prev(chars, i).is_some_and(is_word) {
        return None;
    }
    let scheme = ["bearer ", "basic "].into_iter().find(|s| starts_with_ci(chars, i, s))?;
    let keep = scheme.len() + run_len(chars, i + scheme.len(), |c| c == ' ');
    let value = i + keep;
    let token = run_len(chars, value, is_token_char);
    if scheme == "basic " && (token < 4 || !chars.get(value..value + token)?.iter().any(char::is_ascii_uppercase)) {
        return bearer(chars, i);
    }
    (token > 0).then_some(Hit { keep, len: keep + token, kind: Kind::Secret })
}

fn line3_token(chars: &[char], i: usize) -> Option<Hit> {
    if prev(chars, i).is_some_and(is_word) {
        return None;
    }
    let prefix = ["sk-", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "xoxr-", "xoxe-", "ghp_", "github_pat_", "glpat-", "AKIA"]
        .into_iter()
        .find(|p| starts_with(chars, i, p))?;
    let len = run_len(chars, i, |c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    (len > prefix.len()).then_some(Hit { keep: 0, len, kind: Kind::Secret })
}

/// Long hex and base64 (including URL-safe) runs. Check components separately so a long
/// path does not qualify on length alone. A slash inside standard base64 needs additional
/// evidence of encoding.
fn secret_blob(chars: &[char], i: usize) -> Option<Hit> {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '_');
    if prev(chars, i).is_some_and(part) || !at(chars, i).is_some_and(part) {
        return None;
    }
    let mut len = run_len(chars, i, part);
    // Never join the end of a hostname or a port to the path that follows it.
    let standalone = prev(chars, i).is_none_or(|c| c.is_whitespace() || matches!(c, '=' | '"' | '\'' | '(' | '['));
    if standalone && at(chars, i + len) == Some('/') {
        let whole = run_len(chars, i, |c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'));
        let body = chars.get(i..i + whole)?;
        if whole >= 32 && (body.contains(&'+') || at(chars, i + whole) == Some('=') || body.iter().any(char::is_ascii_uppercase)) {
            len = whole;
        }
    }
    if len < 32 {
        return None;
    }
    let body = chars.get(i..i + len)?;
    let padding = run_len(chars, i + len, |c| c == '=');
    let encoded = body.iter().all(char::is_ascii_hexdigit) || padding > 0 || body.contains(&'+')
        || body.iter().any(char::is_ascii_uppercase)
        || (body.iter().any(char::is_ascii_digit) && !body.contains(&'-') && !body.contains(&'_'));
    encoded.then_some(Hit { keep: 0, len: len + padding, kind: Kind::Secret })
}

fn email(chars: &[char], i: usize) -> Option<Hit> {
    let local_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-');
    if prev(chars, i).is_some_and(local_char) {
        return None;
    }
    let local = run_len(chars, i, local_char);
    if local == 0 || at(chars, i + local) != Some('@') {
        return None;
    }
    let start = i + local + 1;
    let domain = run_len(chars, start, |c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    let trimmed = text(chars, start, domain).trim_end_matches('.').len();
    let name = text(chars, start, trimmed);
    let tld_ok = name.rsplit('.').next().is_some_and(|t| !t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric()));
    (name.contains('.') && tld_ok).then_some(Hit { keep: 0, len: local + 1 + trimmed, kind: Kind::Email })
}

fn mac(chars: &[char], i: usize) -> Option<Hit> {
    if prev(chars, i).is_some_and(|c| is_word(c) || matches!(c, ':' | '-')) {
        return None;
    }
    let sep = at(chars, i + 2).filter(|c| matches!(c, ':' | '-'))?;
    for g in 0..6 {
        let base = i + 3 * g;
        if !(at(chars, base).is_some_and(|c| c.is_ascii_hexdigit()) && at(chars, base + 1).is_some_and(|c| c.is_ascii_hexdigit())) {
            return None;
        }
        if g < 5 && at(chars, base + 2) != Some(sep) {
            return None;
        }
    }
    if at(chars, i + 17).is_some_and(|c| is_word(c) || c == sep) {
        return None;
    }
    Some(Hit { keep: 0, len: 17, kind: Kind::Mac })
}

/// A `/nn` prefix length right after an address, as a length to include.
fn prefix_length(chars: &[char], j: usize) -> usize {
    if at(chars, j) != Some('/') {
        return 0;
    }
    match run_len(chars, j + 1, |c| c.is_ascii_digit()) {
        n @ 1..=3 if !at(chars, j + 1 + n).is_some_and(is_word) => 1 + n,
        _ => 0,
    }
}

/// Whether an IPv6 literal may start at `i` after a colon: only when the colon ends a label
/// (`src:fe80::1`, `peer:2001:db8::1`), not when it is part of an address or a time. The label
/// is the run of word characters before the colon; it must hold a character that is not a hex
/// digit. With no word before the colon, the character there must not be a colon or a dot.
fn ipv6_after_label(chars: &[char], i: usize) -> bool {
    let Some(colon) = i.checked_sub(1) else { return false };
    let word = (0..colon).rev().take_while(|&k| at(chars, k).is_some_and(is_word)).count();
    if word == 0 {
        return !colon.checked_sub(1).and_then(|k| at(chars, k)).is_some_and(|c| matches!(c, ':' | '.'));
    }
    (colon - word..colon).any(|k| at(chars, k).is_some_and(|c| !c.is_ascii_hexdigit()))
}

fn ipv6(chars: &[char], i: usize) -> Option<Hit> {
    match prev(chars, i) {
        Some(':') if ipv6_after_label(chars, i) => {}
        Some(c) if is_word(c) || matches!(c, ':' | '.') => return None,
        _ => {}
    }
    let first = at(chars, i)?;
    if !(first.is_ascii_hexdigit() || first == ':') {
        return None;
    }
    let mut n = run_len(chars, i, |c| c.is_ascii_hexdigit() || c == ':' || c == '.');
    // Every candidate below is a start of this run and needs two colons.
    if chars.get(i..i + n).is_none_or(|run| run.iter().filter(|c| **c == ':').count() < 2) {
        return None;
    }
    // A sentence may end right after the address.
    loop {
        let candidate = text(chars, i, n);
        if candidate.matches(':').count() >= 2
            && candidate.chars().any(|c| c.is_ascii_hexdigit())
            && candidate.parse::<std::net::Ipv6Addr>().is_ok()
        {
            break;
        }
        if n > 2 && (candidate.ends_with('.') || (candidate.ends_with(':') && !candidate.ends_with("::"))) {
            n -= 1;
        } else {
            return None;
        }
    }
    let mut end = i + n;
    if at(chars, end) == Some('%') {
        // A zone may hold dots (`%eth0.10`); a dot that ends a sentence is not part of it.
        let run = run_len(chars, end + 1, |c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        let zone = text(chars, end + 1, run).trim_end_matches('.').chars().count();
        if zone > 0 {
            end += 1 + zone;
        }
    }
    end += prefix_length(chars, end);
    if at(chars, end).is_some_and(is_word) {
        return None;
    }
    Some(Hit { keep: 0, len: end - i, kind: Kind::Ip })
}

fn ipv4(chars: &[char], i: usize) -> Option<Hit> {
    if prev(chars, i).is_some_and(|c| is_word(c) || c == '.') {
        return None;
    }
    let run = run_len(chars, i, |c| c.is_ascii_digit() || c == '.');
    // The shortest address, `0.0.0.0`, has seven characters.
    if run < 7 {
        return None;
    }
    let candidate = text(chars, i, run);
    let trimmed = candidate.trim_end_matches('.');
    let parts: Vec<&str> = trimmed.split('.').collect();
    let octets = parts.len() == 4 && parts.iter().all(|p| (1..=3).contains(&p.len()) && p.parse::<u16>().is_ok_and(|v| v <= 255));
    if !octets {
        return None;
    }
    let mut end = i + trimmed.len();
    if at(chars, end).is_some_and(is_word) {
        return None;
    }
    end += prefix_length(chars, end);
    Some(Hit { keep: 0, len: end - i, kind: Kind::Ip })
}

/// Internal host name suffixes. Shared with the link check of [`crate::integration_inventory`].
pub const INTERNAL_SUFFIXES: [&str; 11] =
    [".local", ".lan", ".internal", ".home.arpa", ".localdomain", ".intranet", ".corp", ".private", ".ts.net", ".localhost", ".home"];

/// Whether a (lower-case) host name is internal.
pub fn internal_host_name(host: &str) -> bool {
    host == "localhost" || INTERNAL_SUFFIXES.iter().any(|s| host.len() > s.len() && host.ends_with(s))
}

fn internal_host(chars: &[char], i: usize) -> Option<Hit> {
    if prev(chars, i).is_some_and(|c| is_word(c) || matches!(c, '.' | '-')) {
        return None;
    }
    let run = run_len(chars, i, |c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    // The shortest internal name has five characters (`x.lan`).
    if run < 5 {
        return None;
    }
    // [`internal_host_name`] of the run without its final dots, lowercased, read in place: the run
    // is ASCII letters, digits, `.` and `-`, so its characters are its bytes and comparing them
    // without regard to ASCII case is comparing the lowercase copy (Wave 39N).
    let candidate = chars.get(i..i + run)?;
    let trimmed = candidate.iter().rposition(|c| *c != '.').and_then(|last| candidate.get(..=last)).unwrap_or_default();
    let is = |tail: &[char], word: &str| tail.len() == word.len() && tail.iter().zip(word.chars()).all(|(c, w)| c.eq_ignore_ascii_case(&w));
    // Every suffix begins with a dot.
    let internal = is(trimmed, "localhost")
        || (trimmed.contains(&'.')
            && INTERNAL_SUFFIXES.iter().any(|s| trimmed.len() > s.len() && trimmed.get(trimmed.len() - s.len()..).is_some_and(|tail| is(tail, s))));
    internal.then_some(Hit { keep: 0, len: trimmed.len(), kind: Kind::Host })
}

fn host_path(chars: &[char], i: usize) -> Option<Hit> {
    if prev(chars, i).is_some_and(|c| !(c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '=' | '[' | ',' | ':' | ';' | '`'))) {
        return None;
    }
    let path_char = |c: char| !c.is_whitespace() && !matches!(c, '"' | '\'' | ')' | ',' | ';' | '<' | '>' | '`');
    // `file:///etc/passwd`, `file://server/share`: keep the scheme, replace the rest.
    if starts_with_ci(chars, i, "file:/") {
        let keep = 5 + run_len(chars, i + 5, |c| c == '/').min(2);
        let rest = text(chars, i + keep, run_len(chars, i + keep, path_char));
        let rest = rest.trim_end_matches('.');
        if rest.is_empty() || rest.starts_with("[redacted-") {
            return None;
        }
        return Some(Hit { keep, len: keep + rest.chars().count(), kind: Kind::Path });
    }
    let c0 = at(chars, i)?;
    let c1 = at(chars, i + 1);
    let unix = c0 == '/' && c1.is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '.' | '_'));
    let home = c0 == '~' && c1 == Some('/');
    let windows = c0.is_ascii_alphabetic() && c1 == Some(':') && at(chars, i + 2) == Some('\\');
    if !(unix || home || windows) {
        return None;
    }
    let run = run_len(chars, i, path_char);
    let path = text(chars, i, run);
    let path = path.trim_end_matches('.');
    let slashes = path.matches('/').count();
    let enough = if unix { (slashes >= 2 && !path.ends_with('/')) || slashes >= 3 } else { path.chars().count() > 3 };
    enough.then_some(Hit { keep: 0, len: path.chars().count(), kind: Kind::Path })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> (String, Tally) {
        let mut t = Tally::default();
        (redact(s, &mut t), t)
    }

    /// Pieces of what the passes look for, and of what is near them, to be joined at random.
    const PIECES: &[&str] = &[
        "host-a1b2c3d4", ".lan", ".local", ".internal", "localhost", "LocalHost", "x", "a", "Z", "9", "07", "198", "51", "192.0.2.1", "1.2.3", "256.1.1.1",
        "fe80::1", "::", ":", "::ffff:1.2.3.4", "%eth0", "/24", "aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-0F", "password", "api_key", "auth[secret]", "token",
        "=", ": ", "\"", "'", "@", "ops@example.org", "ghp_", "AKIA", "eyJ", "eyJhbGciOi.eyJzdWIiOi.sig_value", "abcdefghijklmnopqrstuvwxyz0123",
        "Bearer ", "basic ", "dXNlcjpwYXNz", "-----BEGIN ", "-----END ", "-----", "ssh-ed25519 ", "AAAAC3NzaC1lZDI1NTE5AAAAIabcdefghijklmnop",
        "://", "https://", "user:pass@", "/home/", "/var/lib/x", "C:\\", "~/", "file:///", "\u{e9}", "\u{200b}", "\t", "\n", "[redacted-ip]", "_", ".",
        "-", "[", "]", ",", ";", "<", ">", "(", ")", "%", "+", " ", "key", "sid", "monkey",
    ];

    fn pieces() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        prop::collection::vec(prop_oneof![9 => prop::sample::select(PIECES).prop_map(str::to_owned), 1 => any::<char>().prop_map(String::from)], 0..40)
            .prop_map(|v| v.concat())
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig { cases: 2_000, failure_persistence: None, ..Default::default() })]
        /// Wave 39N: the check that stops at the first match, and asks each pass only where it can
        /// begin, answers exactly as a full [`redact`] counts: anything but a host path.
        #[test]
        fn finds_beyond_paths_answers_as_redact_counts(text in pieces()) {
            let (_, t) = r(&text);
            proptest::prop_assert_eq!(finds_beyond_paths(&text), t.total() > t.path, "{:?}", text);
        }
    }

    #[test]
    fn finds_beyond_paths_finds_each_kind_but_a_path() {
        let synthetic_pem = format!("-----{b} OPENSSH {k}-----\nb3Blbn\n-----{e} OPENSSH {k}-----", b = "BEGIN", e = "END", k = "PRIVATE KEY");
        let cases: [(&str, bool); 9] = [
            ("from 192.0.2.0 now", true),
            ("v6 fe80::1%eth0 up", true),
            ("mac aa:bb:cc:dd:ee:0f seen", true),
            ("token=abc123&x=1", true),
            ("mail owner@example.org.", true),
            ("host sample-host.lan up", true),
            (synthetic_pem.as_str(), true),
            ("file /var/lib/defense/queue.sqlite.", false),
            ("Rule hit: ssh brute force; 12 attempts at 12:30:45 on 2026-12-09.", false),
        ];
        for (text, found) in cases {
            assert_eq!(finds_beyond_paths(text), found, "{text}");
        }
        // A hidden character cannot split a match here either.
        assert!(finds_beyond_paths("192.0\u{200b}.2.1"));
    }

    #[test]
    fn private_advice_keeps_locations_while_full_redaction_still_hides_them() {
        let context = "198.51.100.42:4444 [2001:db8::42]:443 /usr/bin/curl desk.lan 02:00:5e:00:53:01";
        assert_eq!(redact_secrets_only(context), context);
        assert_eq!(shown_secrets_only(context, 160), context);
        let sanitized = "[redacted-ip]:4444 [[redacted-ip]]:443 [redacted-path] [redacted-host] [redacted-mac]";
        assert_eq!(r(context).0, sanitized);
        assert_eq!(shown(context, 160), sanitized);
        let paths = r"/usr/local/share/applications/example/runner C:\Program Files\Example\app.exe ~/notes/log";
        assert_eq!(redact_secrets_only(paths), paths);
        let url = "https://198.51.100.42:4444/Applications/Example/Contents/MacOS/Example";
        assert_eq!(redact_secrets_only(url), url);
    }

    #[test]
    fn private_advice_scrubs_credentials_without_losing_the_destination() {
        let value = "z2".repeat(5);
        for key in ["token", "password", "secret", "api_key", "key"] {
            assert_eq!(redact_secrets_only(&format!("{key}={value}")), format!("{key}=[redacted-secret]"));
        }
        let login = format!("user:{value}");
        let input = format!("https://{login}@desk.lan:4444/a/b?token={value} Bearer {value}");
        let expected = "https://[redacted-secret]@desk.lan:4444/a/b?token=[redacted-secret] Bearer [redacted-secret]";
        assert_eq!(redact_secrets_only(&input), expected);
        assert_eq!(shown_secrets_only(expected, 160), expected);
        assert_eq!(redact_secrets_only(&format!("Bearer {}", "z".repeat(5))), "Bearer [redacted-secret]");
        let basic = ["dXNl", "cjpw", "YXNz"].concat();
        assert_eq!(redact_secrets_only(&format!("Authorization: Basic {basic}")), "Authorization: Basic [redacted-secret]");
    }

    #[test]
    fn private_advice_scrubs_keys_tokens_and_opaque_blobs() {
        let payload = "Ab7x".repeat(6);
        for label in ["PRIVATE", "PUBLIC"] {
            let pem = format!("-----BEGIN {label} KEY-----\n{payload}\n-----END {label} KEY-----");
            assert_eq!(redact_secrets_only(&pem), "[redacted-key]");
        }
        assert_eq!(redact_secrets_only(&format!("ssh-ed25519 {payload}")), "[redacted-key]");
        for prefix in ["ghp_", "github_pat_", "glpat-", "sk-", "sk-proj-", "xoxb-", "xoxr-", "AKIA"] {
            assert_eq!(redact_secrets_only(&format!("{prefix}{payload}")), "[redacted-secret]", "{prefix}");
        }
        for blob in [
            format!("eyJ{payload}.eyJ{payload}.{payload}"),
            "a0b1".repeat(8),
            format!("{payload}/{payload}+QQ=="),
            "Az9_".repeat(12),
        ] {
            assert_eq!(redact_secrets_only(&format!("saw {blob} here")), "saw [redacted-secret] here");
        }
    }

    #[test]
    fn private_advice_strips_hidden_characters_and_scrubs_before_truncation() {
        let value = "a7".repeat(16);
        let input = format!("東京\npass\u{200b}word={value}\u{202e}\0");
        assert_eq!(shown_secrets_only(&input, 160), "東京 password=[redacted-secret]");
        assert_eq!(shown_secrets_only(&value, 5), "[red…");
        assert_eq!(shown_secrets_only("東京駅", 2), "東…");
        assert_eq!(shown_secrets_only("東京駅", 0), "");
    }

    #[test]
    fn plain_text_is_unchanged() {
        for s in [
            "Rule hit: ssh brute force; 12 attempts at 12:30:45 on 2026-12-09.",
            "crate::ai_budget and Rust::std paths",
            "Bearer of bad news",
            "See docs/PROJECT-ADDITIONS.md and TCP/UDP flows.",
            "version 1.2.3 and 1.2.3.4.5",
            "Basic authentication was off",
            "author: the owner",
        ] {
            let (out, t) = r(s);
            assert_eq!((out.as_str(), t.total()), (s, 0), "{s}");
        }
    }

    #[test]
    fn each_kind_is_replaced_and_counted() {
        let cases: [(&str, &str, Kind); 22] = [
            ("from 10.0.0.0 now", "from [redacted-ip] now", Kind::Ip),
            ("net 192.168.0.0/24.", "net [redacted-ip].", Kind::Ip),
            ("cgnat 100.64.0.1", "cgnat [redacted-ip]", Kind::Ip),
            ("loop 127.0.0.1:8080", "loop [redacted-ip]:8080", Kind::Ip),
            ("v6 fe80::1%eth0 up", "v6 [redacted-ip] up", Kind::Ip),
            ("v6 [2001:db8::42]:443", "v6 [[redacted-ip]]:443", Kind::Ip),
            ("at ::ffff:172.16.0.0.", "at [redacted-ip].", Kind::Ip),
            ("mac aa:bb:cc:dd:ee:0f seen", "mac [redacted-mac] seen", Kind::Mac),
            ("mac AA-BB-CC-DD-EE-FF", "mac [redacted-mac]", Kind::Mac),
            ("Authorization: Bearer abcdef0123456789", "Authorization: Bearer [redacted-secret]", Kind::Secret),
            ("token=abc123&x=1", "token=[redacted-secret]&x=1", Kind::Secret),
            ("api_key: \"zz9\"", "api_key: \"[redacted-secret]\"", Kind::Secret),
            ("PASSWORD = hunter2", "PASSWORD = [redacted-secret]", Kind::Secret),
            ("use ghp_abcdefghijklmnopqrstu now", "use [redacted-secret] now", Kind::Secret),
            ("jwt eyJhbGciOi.eyJzdWIiOi.sig_value", "jwt [redacted-secret]", Kind::Secret),
            ("url https://user:pw@example.com/x", "url https://[redacted-secret]@example.com/x", Kind::Secret),
            ("mail owner@example.org.", "mail [redacted-email].", Kind::Email),
            ("host sample-host.lan up", "host [redacted-host] up", Kind::Host),
            ("file /var/lib/defense/queue.sqlite.", "file [redacted-path].", Kind::Path),
            ("home ~/notes/x", "home [redacted-path]", Kind::Path),
            ("key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc comment", "key [redacted-key] comment", Kind::Key),
            ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n-----END OPENSSH PRIVATE KEY----- after", "[redacted-key] after", Kind::Key),
        ];
        for (input, want, kind) in cases {
            let (out, t) = r(input);
            assert_eq!(out, want, "{input}");
            assert_eq!(t.total(), 1, "{input}: {t:?}");
            let mut one = Tally::default();
            one.add(kind);
            assert_eq!(t, one, "{input}");
        }
    }

    #[test]
    fn counts_add_up_and_markers_are_not_matched_again() {
        let (out, t) = r("localhost:8080 and gw.home.arpa");
        assert_eq!((out.as_str(), t.host), ("[redacted-host]:8080 and [redacted-host]", 2));
        let (out, t) = r("a 10.0.0.0 b 198.51.100.7 c fe80::2 d token=x e aa:bb:cc:dd:ee:ff");
        assert_eq!(out, "a [redacted-ip] b [redacted-ip] c [redacted-ip] d token=[redacted-secret] e [redacted-mac]");
        assert_eq!((t.ip, t.secret, t.mac, t.total()), (3, 1, 1, 5));
        let mut again = Tally::default();
        assert_eq!(redact(&out, &mut again), out);
        assert_eq!(again.total(), 0);
    }

    #[test]
    fn hidden_characters_cannot_split_a_match() {
        let (out, t) = r("10.0\u{200b}.0.1 and pass\u{0}word=x");
        assert_eq!(out, "[redacted-ip] and password=[redacted-secret]");
        assert_eq!(t.total(), 2);
    }

    #[test]
    fn quoted_keys_and_quoted_values_are_redacted_whole() {
        // Neon Pass 1 #1: JSON- and single-quoted keys, and quoted values with spaces.
        for (input, want, n) in [
            (
                r#"{"password": "hunter2", "api_key": "live-secret", "token": "abc123"}"#,
                r#"{"password": "[redacted-secret]", "api_key": "[redacted-secret]", "token": "[redacted-secret]"}"#,
                3,
            ),
            ("{'secret': 'xyz'}", "{'secret': '[redacted-secret]'}", 1),
            (r#"password="my secret phrase" next"#, r#"password="[redacted-secret]" next"#, 1),
            (r#"{"password":"a \"quoted\" b", "x": 1}"#, r#"{"password":"[redacted-secret]", "x": 1}"#, 1),
            ("password='line one\nline two' after", "password='[redacted-secret]' after", 1),
            (r#"<td>password="open <b>x</b>"#, r#"<td>password="[redacted-secret]<b>x</b>"#, 1),
        ] {
            let (out, t) = r(input);
            assert_eq!(out, want, "{input}");
            assert_eq!((t.secret, t.total()), (n, n), "{input}");
            for leaked in ["hunter2", "live-secret", "abc123", "xyz", "secret phrase", "quoted", "line two"] {
                assert!(!out.contains(leaked), "{input}: {leaked}");
            }
            let mut again = Tally::default();
            assert_eq!((redact(&out, &mut again), again.total()), (out.clone(), 0), "{input}");
        }
        // A quoted key word that is not followed by `=` or `:` is prose, not a pair.
        let (out, t) = r(r#"the "password" field is required"#);
        assert_eq!((out.as_str(), t.total()), (r#"the "password" field is required"#, 0));
        // A Bearer value inside quotes is left to the bearer pass, counted once.
        let (out, t) = r(r#"{"authorization": "Bearer abcdef0123456789"}"#);
        assert_eq!((out.as_str(), t.total()), (r#"{"authorization": "Bearer [redacted-secret]"}"#, 1));
    }

    #[test]
    fn credential_names_are_found_in_any_segment_or_bracket() {
        // Neon Pass 1 #2.
        for key in [
            "session_id", "jwt", "bearer", "sid", "api_token_v2", "secret_val", "token[0]", "auth[secret]", "user[pass]",
            "JSESSIONID", "phpsessid", "x-api-key", "accessToken", "csrf.cookie",
        ] {
            assert!(secret_key(key), "{key}");
            let (out, t) = r(&format!("{key}=abc123def456"));
            assert_eq!((out, t.secret), (format!("{key}=[redacted-secret]"), 1), "{key}");
        }
        for key in ["page", "lang", "author", "keyboard", "sidebar", "passage", "monkey", "id", "user[name]"] {
            assert!(!secret_key(key), "{key}");
        }
        let (out, t) = r("see ?page=2&lang=en");
        assert_eq!((out.as_str(), t.total()), ("see ?page=2&lang=en", 0));
    }

    #[test]
    fn bracketed_values_file_urls_and_labelled_ipv6_are_redacted() {
        // Neon Pass 1 #3 (a): a value in brackets is a value, not a marker.
        let (out, t) = r("password=[s3cr3t] end");
        assert_eq!((out.as_str(), t.secret), ("password=[redacted-secret] end", 1));
        // (b): file URLs keep the scheme and lose the path.
        for (input, want) in [
            ("open file:///etc/passwd now", "open file://[redacted-path] now"),
            ("see file://server/share/notes.txt.", "see file://[redacted-path]."),
            ("src=\"FILE:/var/lib/x\"", "src=\"FILE:/[redacted-path]\""),
        ] {
            let (out, t) = r(input);
            assert_eq!((out.as_str(), t.path, t.total()), (want, 1, 1), "{input}");
            let mut again = Tally::default();
            assert_eq!((redact(&out, &mut again), again.total()), (out.clone(), 0), "{input}");
        }
        let (out, t) = r("profile:/x and file: none");
        assert_eq!((out.as_str(), t.total()), ("profile:/x and file: none", 0));
        // (c): an address after a label and colon, and a zone with a dot.
        for (input, want) in [
            ("src:fe80::1 dst", "src:[redacted-ip] dst"),
            ("peer:2001:db8::1 up", "peer:[redacted-ip] up"),
            ("v6 fe80::1%eth0.10 up", "v6 [redacted-ip] up"),
            ("v6 fe80::1%eth0.", "v6 [redacted-ip]."),
        ] {
            let (out, t) = r(input);
            assert_eq!((out.as_str(), t.ip, t.total()), (want, 1, 1), "{input}");
        }
        // Times and paths with colons stay.
        for s in ["at 12:30:45 on", "crate::ai_budget", "a::b::c"] {
            let (out, t) = r(s);
            assert_eq!((out.as_str(), t.total()), (s, 0), "{s}");
        }
    }

    #[test]
    fn visibly_blank_counts_hidden_characters_as_nothing() {
        // Neon Pass 1 #5.
        for s in ["", "  ", "\u{200b}\u{feff}", " \u{200d}\t\u{2060} ", "\u{202e}"] {
            assert!(visibly_blank(s), "{s:?}");
        }
        for s in ["a", "\u{200b}a\u{200b}", " . "] {
            assert!(!visibly_blank(s), "{s:?}");
        }
    }

    #[test]
    fn links_are_checked_without_their_path() {
        assert!(!sensitive_in_link("/docs/runbook/backup.md"));
        assert!(!sensitive_in_link("https://example.org/a/b"));
        assert!(sensitive_in_link("https://example.org/?token=x"));
        assert!(sensitive_in_link("https://example.org/10.0.0.0"));
        assert!(sensitive_in_link("/docs/owner@example.org"));
    }
}
