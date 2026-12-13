//! One case as a report that can be shown to somebody else: JSON, and one self-contained HTML page.
//!
//! ```text
//! case ──▶ SanitizedExportInput ──▶ pseudonyms ──▶ scrub ──▶ JSON / HTML ──▶ verify_sanitized_bytes
//!                                  (known names)  (patterns)                 (refuses a survivor)
//! ```
//!
//! - **Known names** (the host, addresses and accounts of the case) become `host-`, `ip-` and
//!   `user-` with eight hex digits of `SHA-256(salt || tag || name)`. The same name reads the same
//!   within one export. Use a new random salt for every export: without one, anybody could hash
//!   their guesses and compare.
//! - **Patterns** (other addresses, private host names, e-mail addresses, keys, tokens, long hex
//!   strings) are replaced by a marker in every text field. Only `case_id` and `evidence_digest`
//!   keep their digests; both must look like what they are.
//! - **The check fails closed.** Each rendered document is read once more as bytes before it is
//!   handed out, and refused if a known name or a private pattern is still in it.
//!
//! What it cannot do: recognise a private name nobody listed. An account or host that appears only
//! in prose, such as a model's summary, stays. The report says so ([`LIMITATION`]).
//!
//! Nothing here writes, sends or stores. The store is read through [`ReadOnlyQueue`] only.

use crate::cases::{self, CaseSource};
use crate::error::Result;
use crate::queue::ReadOnlyQueue;
use crate::sql::{self, reject};
use regex::{Captures, Regex};
use serde::Serialize;
use sha2::{Digest, Sha256};
use spud_proto::{Map, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::ops::Range;
use std::sync::{Arc, Mutex, OnceLock};

/// The `schema` of the JSON document.
pub const SANITIZED_EXPORT_SCHEMA: &str = "spudguard.sanitized-incident-export.v1";
/// What every export says it is.
pub const NOTICE: &str = "Sanitized incident report — private hostnames, addresses and credentials removed.";
/// What every export says it may have missed.
pub const LIMITATION: &str =
    "Automatic redaction cannot recognise every private name. Read this report before you share it.";

/// Most entries of one list.
pub const MAX_ITEMS: usize = 256;
/// Most bytes of all texts together. A stored case holds at most 64 KiB and a 48 kB result.
pub const MAX_TEXT_BYTES: usize = 1_048_576;
/// Longest known name, in characters.
pub const MAX_NAME_CHARS: usize = 256;
/// Known host and account names shorter than this are replaced where they stand alone, but a
/// survivor does not refuse the export: two letters are in every word.
pub const MIN_AUDITED_CHARS: usize = 3;

const LEAK: &str = "sanitized_export_leak";
const INPUT: &str = "sanitized_export_input";
const LIMIT: &str = "sanitized_export_limit";

// ------------------------------------------------------------------- input

/// One case, before anything is removed from it. `Debug` shows none of it.
#[derive(Clone, Default)]
pub struct SanitizedExportInput {
    /// `[A-Za-z0-9._:-]`, kept as it is.
    pub case_id: String,
    pub state: String,
    pub severity: String,
    /// Unix seconds.
    pub created_utc: Option<i64>,
    /// Unix seconds.
    pub updated_utc: Option<i64>,
    pub rule_codes: Vec<String>,
    /// The machine the case is about.
    pub host_label: Option<String>,
    /// Addresses of the case, private or not.
    pub source_ips: Vec<String>,
    /// Accounts of the case.
    pub usernames: Vec<String>,
    pub summary_lines: Vec<String>,
    /// What a model wrote about it.
    pub ai_verdict_summary: Option<String>,
    pub timeline_notes: Vec<String>,
    /// 64 lowercase hex digits, kept as they are.
    pub evidence_digest: Option<String>,
}

impl fmt::Debug for SanitizedExportInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SanitizedExportInput").finish_non_exhaustive()
    }
}

impl SanitizedExportInput {
    fn check(&self) -> Result<()> {
        let id_ok = |s: &str| {
            (1..=128).contains(&s.len())
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        };
        let word_ok =
            |s: &str| s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-'));
        if !id_ok(&self.case_id)
            || !word_ok(&self.state)
            || !word_ok(&self.severity)
            || !self.evidence_digest.as_deref().is_none_or(|d| sql::is_hex(d, 64))
        {
            return Err(reject(INPUT));
        }
        let lists = [&self.rule_codes, &self.source_ips, &self.usernames, &self.summary_lines, &self.timeline_notes];
        let bytes: usize = lists.into_iter().flatten().chain(&self.ai_verdict_summary).map(String::len).sum();
        if lists.iter().any(|l| l.len() > MAX_ITEMS) || bytes > MAX_TEXT_BYTES {
            return Err(reject(LIMIT));
        }
        Ok(())
    }
}

fn within(text: &str, chars: usize) -> bool {
    text.chars().nth(chars).is_none()
}

// ------------------------------------------------------------- known names

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Host,
    Ip,
    User,
    /// A name the site listed itself ([`crate::community_share`]). Always [`SITE_PSEUDONYM`].
    Site,
}

/// What every site term becomes: the same for all of them, so none can be told apart or counted.
pub(crate) const SITE_PSEUDONYM: &str = "site-redacted";

impl Kind {
    fn tag(self) -> &'static str {
        match self {
            Kind::Host => "host",
            Kind::Ip => "ip",
            Kind::User => "user",
            Kind::Site => "site",
        }
    }

    /// Where it is counted.
    fn counted(self) -> &'static str {
        match self {
            Kind::Host => "known_hosts",
            Kind::Ip => "known_addresses",
            Kind::User => "known_accounts",
            Kind::Site => "known_site_terms",
        }
    }
}

/// `<tag>-<8 hex>`: the same for every spelling of one name, and different in every export.
fn pseudonym(salt: &[u8; 32], kind: Kind, name: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(salt);
    hash.update(kind.tag());
    hash.update(name);
    let hex = hex::encode(hash.finalize());
    format!("{}-{}", kind.tag(), hex.get(..8).unwrap_or_default())
}

/// One known name.
struct Known {
    /// As given.
    raw: String,
    pseudonym: String,
    /// A name of this case alone, such as its id: what searches for it is made for this case and
    /// never kept for another ([`Made`]).
    apart: bool,
}

/// The known names of one case. Holds them in the clear; `Debug` shows none.
struct Names<'s> {
    known: Vec<Known>,
    addresses: BTreeMap<IpAddr, String>,
    /// Every name that is not an address, longest first: in one expression, or in a batch in two,
    /// the names a case shares with others of its batch (one machine and its accounts, made once
    /// for all of them) and those of the case alone (its id). Searched for as one. Each with its
    /// source, so that the guard of the case can use the same where it searches for the same.
    patterns: Vec<(String, Arc<Regex>)>,
    replacements: BTreeMap<String, (Kind, String)>,
    /// The site terms every case of a batch shares, made into names once for all of them
    /// ([`SharedTerms`]). Read after the case's own names, as if added after them: where both
    /// know a name, the case's own meaning wins, as it did when each case carried every term.
    shared: Option<&'s Names<'static>>,
}

impl<'s> Names<'s> {
    fn new(input: &SanitizedExportInput, further: &[(Kind, String)], salt: &[u8; 32]) -> Result<Self> {
        let further: Vec<(Kind, String, bool)> = further.iter().map(|(kind, n)| (*kind, n.clone(), false)).collect();
        Self::of_case(input, &further, salt, None)
    }

    /// The names of `input` and `further` (each with whether it is of this case alone), and the
    /// `shared` terms of its batch.
    fn of_case(
        input: &SanitizedExportInput,
        further: &[(Kind, String, bool)],
        salt: &[u8; 32],
        shared: Option<&'s SharedTerms>,
    ) -> Result<Self> {
        let given = (input.host_label.iter().map(|n| (Kind::Host, n, false)))
            .chain(input.source_ips.iter().map(|n| (Kind::Ip, n, false)))
            .chain(input.usernames.iter().map(|n| (Kind::User, n, false)))
            .chain(further.iter().map(|(kind, n, apart)| (*kind, n, *apart)));
        Self::of(given, salt, shared.map(|s| &s.names), shared.map(|s| &s.made))
    }

    fn of<'n>(
        given: impl Iterator<Item = (Kind, &'n String, bool)>,
        salt: &[u8; 32],
        shared: Option<&'s Names<'static>>,
        made: Option<&Made>,
    ) -> Result<Self> {
        if salt.iter().all(|b| *b == 0) {
            return Err(reject("sanitized_export_salt"));
        }
        let mut names =
            Names { known: Vec::new(), addresses: BTreeMap::new(), patterns: Vec::new(), replacements: BTreeMap::new(), shared };
        // The words of the names shared with other cases, and of those of this case alone.
        let (mut kept, mut apart) = (Vec::new(), Vec::new());
        for (kind, name, alone) in given {
            if !within(name, MAX_NAME_CHARS) {
                return Err(reject(LIMIT));
            }
            // As the text will be when it is searched.
            let name = normalize(name, rules()?).ok_or(reject(LIMIT))?;
            let name = name.trim();
            if !name.is_empty() {
                names.add(kind, name, salt, alone, if alone { &mut apart } else { &mut kept });
            }
        }
        for (mut words, made) in [(kept, made), (apart, None)] {
            words.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
            words.dedup();
            if !words.is_empty() {
                let any: Vec<String> = words.iter().map(|w| regex::escape(w)).collect();
                let any = format!("(?i){}", any.join("|"));
                let pattern = match made {
                    Some(made) => made.pattern(&any)?,
                    None => Arc::new(name_regex(&any).map_err(|_| reject(LIMIT))?),
                };
                names.patterns.push((any, pattern));
            }
        }
        Ok(names)
    }

    /// Adds one name, and the words it is searched for by to `words`.
    fn add(&mut self, kind: Kind, name: &str, salt: &[u8; 32], apart: bool, words: &mut Vec<String>) {
        let address = bare_address(name);
        let spelled = address.map_or_else(|| name.to_lowercase(), |a| a.to_string());
        let pseudonym = match (address, kind) {
            (None, Kind::Site) => SITE_PSEUDONYM.to_owned(),
            _ => pseudonym(salt, if address.is_some() { Kind::Ip } else { kind }, &spelled),
        };
        if let Some(address) = address {
            self.addresses.insert(address, pseudonym.clone());
        } else if !spelled.is_empty() {
            // The first of two meanings wins, so the host field and the text agree.
            self.replacements.entry(spelled.clone()).or_insert((kind, pseudonym.clone()));
            words.push(spelled.clone());
            // `web01.example.test` is also written `web01`.
            if kind == Kind::Host
                && let Some((short, _)) = spelled.split_once('.')
                && short.chars().nth(MIN_AUDITED_CHARS - 1).is_some()
                && !short.bytes().all(|b| b.is_ascii_digit())
            {
                self.replacements.entry(short.to_owned()).or_insert((kind, pseudonym.clone()));
                words.push(short.to_owned());
                self.known.push(Known { raw: short.to_owned(), pseudonym: pseudonym.clone(), apart });
            }
        }
        self.known.push(Known { raw: name.to_owned(), pseudonym, apart });
    }

    fn shown(&self, name: &str) -> Option<String> {
        // In any case, as the text is searched: the first of two meanings wins here too.
        let name = normalize(name, rules().ok()?)?.trim().to_lowercase();
        self.all_known().find(|k| k.raw.to_lowercase() == name).map(|k| k.pseudonym.clone())
    }

    /// The case's own names, then the shared ones.
    fn all_known(&self) -> impl Iterator<Item = &Known> {
        self.known.iter().chain(self.shared.into_iter().flat_map(|s| s.known.iter()))
    }

    /// The pseudonym of a known address: the case's own first.
    fn address(&self, address: &IpAddr) -> Option<&String> {
        self.addresses.get(address).or_else(|| self.shared?.addresses.get(address))
    }

    /// What a known name (lowercase) becomes: the case's own meaning first.
    fn replacement(&self, spelled: &str) -> Option<&(Kind, String)> {
        self.replacements.get(spelled).or_else(|| self.shared?.replacements.get(spelled))
    }

    /// The expressions of the case's own names and of the shared ones, in that order.
    fn patterns(&self) -> Vec<&Regex> {
        self.patterns.iter().chain(self.shared.into_iter().flat_map(|s| &s.patterns)).map(|(_, p)| &**p).collect()
    }
}

/// Expressions already made for one batch, by what they search for. The names of one machine and
/// its accounts come back case after case: what searches for them is made once and searched with
/// for every one of those cases (one expression, so what it has learnt of the text is kept too).
#[derive(Default)]
struct Made {
    patterns: Mutex<HashMap<String, Arc<Regex>>>,
    sets: Mutex<HashMap<Vec<[String; 3]>, Arc<NameSet>>>,
}

/// Most expressions of either kind one batch keeps: a bound on what it holds. Past it, each is
/// made for its case alone.
const MADE_MAX: usize = 128;

impl Made {
    fn pattern(&self, source: &str) -> Result<Arc<Regex>> {
        if let Some(found) = self.patterns.lock().ok().and_then(|made| made.get(source).cloned()) {
            return Ok(found);
        }
        let pattern = Arc::new(name_regex(source).map_err(|_| reject(LIMIT))?);
        if let Ok(mut made) = self.patterns.lock()
            && made.len() < MADE_MAX
        {
            made.insert(source.to_owned(), Arc::clone(&pattern));
        }
        Ok(pattern)
    }

    fn set(&self, names: &[[String; 3]], ready: &[(String, Arc<Regex>)]) -> Result<Arc<NameSet>> {
        if let Some(found) = self.sets.lock().ok().and_then(|made| made.get(names).cloned()) {
            return Ok(found);
        }
        let set = Arc::new(NameSet::new(names, ready)?);
        if let Ok(mut made) = self.sets.lock()
            && made.len() < MADE_MAX
        {
            made.insert(names.to_vec(), Arc::clone(&set));
        }
        Ok(set)
    }
}

/// An expression of plain names: `(?i)` and escaped words, as [`Names`] and [`NameSet`] make
/// them. Where it is ASCII and holds no `k` or `s`, it is made with ASCII case folding, which is
/// much cheaper to make and finds exactly what Unicode case folding finds: of the ASCII
/// characters only `k` (KELVIN SIGN) and `s` (LATIN SMALL LETTER LONG S) have a case fold
/// outside ASCII, and an escape adds a backslash, never a letter. A stored case id (`evt-` and 64
/// hex digits), made anew for every case of a batch, is one of these. Any other is made as before.
fn name_regex(source: &str) -> std::result::Result<Regex, regex::Error> {
    let ascii = source.is_ascii() && !source.bytes().any(|b| matches!(b.to_ascii_lowercase(), b'k' | b's'));
    regex::RegexBuilder::new(source).unicode(!ascii).build()
}

/// The site terms every case of one batch shares, made into names and a guard once for the whole
/// batch instead of once for every case. Every case is still scrubbed and checked with them, as
/// when each case carried them all; only the work of making them is shared. Holds the terms in
/// the clear; it has no `Debug`.
pub(crate) struct SharedTerms {
    names: Names<'static>,
    guard: LeakGuard,
    /// What the cases of the batch have in common besides.
    made: Made,
    /// As given, trimmed: to tell a case's own term that is one of them.
    terms: Vec<String>,
    salt: [u8; 32],
}

impl SharedTerms {
    /// At most [`MAX_ITEMS`] terms, each at most [`MAX_NAME_CHARS`]; `salt` is the batch's, the
    /// one every case of it is scrubbed with.
    pub(crate) fn new(site_terms: &[String], salt: &[u8; 32]) -> Result<Self> {
        if site_terms.len() > MAX_ITEMS {
            return Err(reject(LIMIT));
        }
        let names = Names::of(site_terms.iter().map(|t| (Kind::Site, t, false)), salt, None, None)?;
        let guard = LeakGuard::of(&names, None)?;
        let terms = site_terms.iter().map(|t| t.trim().to_owned()).collect();
        Ok(SharedTerms { names, guard, made: Made::default(), terms, salt: *salt })
    }

    /// `term` is one of the shared terms, but for ASCII case: as a case's own term it would add
    /// nothing.
    pub(crate) fn holds(&self, term: &str) -> bool {
        let term = term.trim();
        self.terms.iter().any(|t| t.eq_ignore_ascii_case(term))
    }
}

/// The address of `text`, without a zone or a prefix length.
fn bare_address(text: &str) -> Option<IpAddr> {
    let text = text.split(['/', '%']).next()?;
    text.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// Without the characters that hide or reorder text, or stand for one that did: a zero-width
/// space inside an address would carry it past every pattern.
fn visible(text: &str) -> String {
    let shown = |c: char| matches!(c, '\n' | '\t') || !(sql::is_hiding_char(c) || c == char::REPLACEMENT_CHARACTER);
    text.chars().filter(|c| shown(*c)).collect()
}

fn word(c: Option<char>) -> bool {
    c.is_some_and(char::is_alphanumeric)
}

/// `range` is not part of a longer word.
fn stands_alone(text: &str, range: &Range<usize>) -> bool {
    let found = text.get(range.clone()).unwrap_or_default();
    let after = text.get(range.end..).and_then(|t| t.chars().next());
    !glued(text, range.start) && !(word(after) && word(found.chars().next_back()))
}

/// What starts at `at` goes on a word that began before it. The letter of an escape begins none:
/// a quoted log has `\nalice` where the machine wrote a line break and `alice`. However often it
/// was quoted: with one backslash or several, the name is there to read.
fn glued(text: &str, at: usize) -> bool {
    let Some((head, tail)) = text.split_at_checked(at) else { return false };
    word(head.chars().next_back()) && word(tail.chars().next()) && !ends_in_escape(head)
}

fn ends_in_escape(head: &str) -> bool {
    let letter = head.strip_suffix(['n', 't', 'r', 'b', 'f']);
    let code = || {
        let (rest, code) = head.split_at_checked(head.len().checked_sub(4)?)?;
        let escaped = escaped_char(code).filter(|c| !c.is_alphanumeric());
        escaped.and(rest.strip_suffix('u'))
    };
    let quoted = |rest: Option<&str>| rest.is_some_and(|rest| rest.ends_with('\\'));
    quoted(letter) || quoted(code())
}

/// What the four digits of `\u003e` stand for; a blank for half of a character.
fn escaped_char(digits: &str) -> Option<char> {
    let code = u32::from_str_radix(digits, 16).ok().filter(|_| digits.bytes().all(|b| b.is_ascii_hexdigit()))?;
    Some(char::from_u32(code).unwrap_or(' '))
}

/// `text` with its JSON escapes read. Those of white space become a blank.
fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((plain, escape)) = rest.split_once('\\') {
        out.push_str(plain);
        let mut after = escape.chars();
        let code = escape.strip_prefix('u').and_then(|u| u.get(..4)).and_then(escaped_char);
        match (after.next(), code) {
            (Some('n' | 't' | 'r' | 'b' | 'f'), _) => out.push(' '),
            (Some(c @ ('\\' | '"' | '/')), _) => out.push(c),
            (_, Some(c)) => {
                out.push(c);
                after = escape.get(5..).unwrap_or_default().chars();
            }
            _ => {
                out.push('\\');
                after = escape.chars();
            }
        }
        rest = after.as_str();
    }
    out.push_str(rest);
    out
}

/// Decode the common transport escapes used by logs before matching anything. A bounded
/// number of layers handles quoted JSON inside URL/HTML text without repeatedly expanding
/// arbitrary prose. Each replacement shrinks the input. An ambiguous field is withheld.
fn normalize(text: &str, rules: &Rules) -> Option<String> {
    let mut text = visible(text);
    for _ in 0..=4 {
        if !rules.encoded.is_match(&text) {
            return Some(text);
        }
        let mut out = String::with_capacity(text.len());
        let mut start = 0;
        let mut ipv6: Option<Vec<(Range<usize>, Option<IpAddr>)>> = None;
        let mut ipv6_idx = 0usize;
        for m in rules.encoded.find_iter(&text) {
            out.push_str(text.get(start..m.start())?);
            start = m.end();
            let raw = m.as_str();
            if raw.starts_with('%') {
                // Preserve a percent run as an IPv6 scope ID only when `find_ipv6()`
                // accepts an address before it and consumes the entire run. Both
                // deduped IPv6 ranges (monotone `start` and strictly increasing `end`)
                // and `find_iter` matches advance monotonically -> O(N + M).
                let ranges = ipv6.get_or_insert_with(|| find_ipv6(&text, rules));
                while ranges.get(ipv6_idx).is_some_and(|(range, _)| range.end < m.end()) {
                    ipv6_idx += 1;
                }
                let scoped = ranges
                    .get(ipv6_idx)
                    .is_some_and(|(range, _)| range.start < m.start() && range.end >= m.end());
                if scoped {
                    out.push_str(raw);
                } else {
                    let bytes = raw
                        .split('%')
                        .skip(1)
                        .map(|s| u8::from_str_radix(s, 16))
                        .collect::<std::result::Result<Vec<_>, _>>()
                        .ok()?;
                    out.push_str(std::str::from_utf8(&bytes).ok()?);
                }
            } else if let Some(code) = raw.trim_start_matches('\\').strip_prefix('u') {
                let c = char::from_u32(u32::from_str_radix(code, 16).ok()?)?;
                // Preserve the quoted angle delimiters used in log excerpts. They are
                // already word boundaries (ends_in_escape), also checked unquoted below.
                if matches!(c, '<' | '>') {
                    out.push_str(raw);
                } else {
                    out.push(c);
                }
            } else if let Some(body) = raw.strip_prefix("&#") {
                let digits = body.trim_end_matches(';');
                let code = match digits.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => digits.parse().ok()?,
                };
                out.push(char::from_u32(code)?);
            } else {
                out.push(match raw {
                    "&amp;" | "&AMP;" => '&',
                    "&lt;" | "&LT;" => '<',
                    "&gt;" | "&GT;" => '>',
                    "&quot;" | "&QUOT;" => '"',
                    "&apos;" => '\'',
                    "&commat;" => '@',
                    "&period;" => '.',
                    "&colon;" => ':',
                    "&sol;" => '/',
                    "&bsol;" => '\\',
                    "&equals;" => '=',
                    "&percnt;" => '%',
                    "&plus;" => '+',
                    "&lowbar;" | "&UnderBar;" => '_',
                    "&nbsp;" | "&Tab;" | "&NewLine;" => ' ',
                    _ => {
                        out.push_str(raw);
                        continue;
                    }
                });
            }
        }
        out.push_str(text.get(start..)?);
        if out == text {
            return Some(text);
        }
        text = visible(&out);
    }
    None
}

/// Recognize a short printable Base64 user/value pair without retaining a decoded copy.
/// Ordinary words, digests and pseudonyms are not secrets merely because they use the alphabet.
fn encoded_pair(word: &str) -> bool {
    let raw = word.trim_end_matches('=');
    if raw.len() % 4 == 1 {
        return false;
    }
    let (mut bits, mut pending, mut count) = (0_u8, 0_u16, 0_usize);
    let mut separator = None;
    let mut continuation = 0;
    for b in raw.bytes() {
        let digit = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return false,
        };
        pending = (pending << 6) | u16::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let byte = (pending >> bits) as u8;
            // Accept plausible UTF-8 in either half without treating arbitrary binary
            // words as text. This is a conservative recognizer, not a text decoder.
            match (continuation, byte) {
                (0, b' '..=b'~') => {}
                (0, 0xc2..=0xf4) => continuation = byte.leading_ones() - 1,
                (1.., 0x80..=0xbf) => continuation -= 1,
                _ => return false,
            }
            if count != 0 && matches!(byte, b':' | b'=') {
                separator.get_or_insert(count);
            }
            count += 1;
        }
    }
    continuation == 0 && separator.is_some_and(|at| count > at + 1)
}

// --------------------------------------------------------------- patterns

/// A blank between a flag and its value, also as an escape a log quoted (`\t`). The check reads
/// every escape that [`unescaped`] reads as a blank as one, so the scrub does too.
macro_rules! cli_sep {
    () => {
        r"(?:[\s\x08\x0c]|\\+[tnrbf])"
    };
}
/// Where a flag or a header may begin: not inside a word, but after a quoted line break (`\n`)
/// or a quoted angle bracket (`\u003c`, which [`normalize`] keeps), which the check reads as a
/// blank and a bracket.
macro_rules! cli_start {
    () => {
        r"(?:^|[^\p{L}\p{N}_-]|\\[tnrbf]|\\u[0-9A-Fa-f]{4})"
    };
}
/// A flag or a header name, then a blank, or `separator` with or without blanks.
macro_rules! cli_then {
    ($separator:literal) => {
        concat!("(?:", cli_sep!(), "*", $separator, cli_sep!(), "*|", cli_sep!(), "+)")
    };
}
const SEP: &str = cli_sep!();
/// A value as [`Rules::secret`] reads one: in quotes that are themselves quoted, in quotes, or,
/// also where the closing quote was cut off, up to a blank. Commas may appear inside or at the
/// start of a credential (Astra R8 P1 #3).
const SECRET_VALUE: &str = r#"(?:(?:\\"(?:[^"\\]|\\{2,}"?|\\[^"\\])*\\?"|\\{2,}"[^"]*"|\\+'[^']*'|"(?:[^"\\]|\\.)*"|'[^']*')[^\s"';)}\]<>]*|\\*["']?[^\s"';]+)"#;
/// A command-line flag that names a secret (`--password`, `--client-secret`, `--db-pass`,
/// `-pass`, `--api-key`), then a blank or `=`. Not inside a word: `by-pass of` is no flag.
const CLI_FLAG: &str = concat!(
    cli_start!(),
    r"--?(?:[a-z0-9]+[_-])*(?:password|passwd|pass|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|secret[_-]?key|credentials?)",
    cli_then!("="),
);
/// A header that names a secret, written with a blank and with or without its colon
/// (`X-API-Key x`, `X-Auth-Token: x`).
const CLI_HEADER: &str =
    concat!(cli_start!(), r"x-(?:[a-z0-9]+-)*(?:api-?key|auth|token|secret|password)", cli_then!(":"));
/// An authorization header with a scheme other than `Bearer`, which [`Rules::bearer`] removes.
const CLI_AUTHORIZATION: &str = concat!(
    cli_start!(),
    r"authorization(?:",
    cli_sep!(),
    "*:",
    cli_sep!(),
    r"*(?:basic|digest|negotiate|ntlm|token|api-?key)|",
    cli_sep!(),
    r"+(?:basic|digest|negotiate|ntlm))",
    cli_sep!(),
    "+",
);
/// A user flag whose value may hold the password (`-u`, `-U`, `--user`, `--proxy-user`).
const CLI_USER: &str = concat!(cli_start!(), r"(?:-u|--user|--proxy[_-]user)", cli_then!("="));
/// The first character of a value that is still there: not a blank, a quote, a delimiter or a
/// marker (read as NUL). Comma-prefixed credentials are detected (Astra R8 P1 #3).
const CLI_LEFT: &str = r#"\\*["']?[^\s\x00"';<>)}\]|`]"#;

struct Rules {
    encoded: Regex,
    base64_word: Regex,
    private_key: Regex,
    public_key: Regex,
    bearer: Regex,
    bearer_left: Regex,
    secret: Regex,
    assignment_left: Regex,
    /// A secret given after a blank to a command-line flag or a header that names one
    /// (`--password x`, `--client-secret "x"`, `-pass x`, `X-API-Key x`, `Authorization: token x`):
    /// the flag (1) and the value (2).
    cli_secret: Regex,
    /// A login whose password follows a user flag (`curl -u name:x`, `--proxy-user name:x`): the
    /// flag (1) and the value (2), which holds a colon.
    cli_login: Regex,
    /// A password flag that names one only after an account (`-u name -p x`) or a bind name
    /// (`-D cn=x -w x`): the flag (1), the blanks (2) and the value (3).
    cli_after_user: Regex,
    /// A command whose short flag takes a password, up to the end of the command: which kind of
    /// command (1 to 4), as [`Self::cli_command_flags`] lists their flags.
    cli_command: Regex,
    /// The password flags of the commands of [`Self::cli_command`] (`-p`; `-a`; `-w`; `-N`, `-P`):
    /// the flag (1), the blanks (2) and the value (3).
    cli_command_flags: [Regex; 4],
    /// What a survivor of [`Self::cli_secret`] or [`Self::cli_login`] looks like to the check. Kept
    /// apart from the replacing expressions; a marker (read as NUL) is no value.
    cli_left: Regex,
    web_token: Regex,
    url_login: Regex,
    mac: Regex,
    ipv4: Regex,
    ipv6_run: Regex,
    ipv6_tail: Regex,
    ipv6_left: Regex,
    email: Regex,
    host: Regex,
    home: Regex,
    hex: Regex,
    blob: Regex,
    url: Regex,
    private_key_left: Regex,
}

impl Rules {
    fn new() -> std::result::Result<Self, regex::Error> {
        // NUL is a private field boundary after normalization. Include it in the
        // spaces of PEM labels, as a producer can split armor across list entries.
        // Keep PEM keywords case-sensitive unless framed by armor dashes so ordinary
        // lowercase prose (e.g. "begin certificate check") is never swallowed.
        let space = r"(?:[\s\x00]|\\+[rnt])+";
        let pem = format!(
            r"{space}(?:[A-Z0-9]+{space}){{0,5}}?(?:(?:PUBLIC|PRIVATE){space}KEY|CERTIFICATE(?:{space}REQUEST)?)"
        );
        let pem_start = format!(r"(?:-*BEGIN{pem}|(?i:-{{2,}}BEGIN{pem}-{{2,}}))");
        let pem_end = format!(r"(?:END{pem}-*|(?i:END{pem}-{{2,}}))");
        Ok(Rules {
            encoded: Regex::new(
                r"(?:%[0-9a-fA-F]{2})+|\\+u[0-9a-fA-F]{4}|&#(?:[xX][0-9A-Fa-f]+|[0-9]+);?|&[A-Za-z]{2,12};",
            )?,
            base64_word: Regex::new(r"[A-Za-z0-9+/_-]{4,}=*")?,
            private_key: Regex::new(&format!(r"(?s){pem_start}.*?(?:{pem_end}|\z)"))?,
            public_key: Regex::new(
                r"(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9-]+@openssh\.com)(?:\s|\\+(?:[tnrbf]|u[0-9A-Fa-f]{4}))+[A-Za-z0-9+/=]{16,}(?:[ \t]+\S+@\S+)?",
            )?,
            // White space may be quoted, as in `Bearer\tabc`. The word alone at the end goes too.
            bearer: Regex::new(
                r"(?i)bearer(?:(?:\s|\\+(?:[tnrbf]|u[0-9a-f]{4}))+\S*|\z)|\b(?:basic|digest)\s+[A-Za-z0-9+/=_-]{16,}",
            )?,
            bearer_left: Regex::new(
                r"(?i)bearer(?:\s|\\+(?:[tnrbf]|u[0-9a-f]{4}))|\b(?:basic|digest)\s+[A-Za-z0-9+/=_-]{16,}",
            )?,
            // The value: in quotes that are themselves quoted (`\"a b\"`), once or more often; in
            // quotes; or, also where the closing quote was cut off, up to a blank.
            secret: Regex::new(
                r#"(?is)(password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key)(\\*["']?\s*[=:]\s*)(?:(?:\\"(?:[^"\\]|\\{2,}"?|\\[^"\\])*\\?"|\\{2,}"[^"]*"|\\+'[^']*'|"(?:[^"\\]|\\.)*"|'[^']*')[^\s"',;)}\]<>]*|\\*["']?[^\s"',;]+)"#,
            )?,
            // A rendered assignment has a marker instead of a value. Keep this check
            // separate from the replacement expression and run it before removing keys.
            assignment_left: Regex::new(
                r#"(?i)(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key)\\*["']?\s*[=:]\s*\\*["']?[\p{L}\p{N}._~+/?!#$%&@*:=\-({\[^|`]"#,
            )?,
            cli_secret: Regex::new(&format!(r"(?is)({CLI_FLAG}|{CLI_HEADER}|{CLI_AUTHORIZATION})({SECRET_VALUE})"))?,
            cli_login: Regex::new(&format!(
                r#"(?is)({CLI_USER})("[^"]*:[^"]*"|'[^']*:[^']*'|\\*["']?[^\s"';:]*:[^\s"';]+)"#
            ))?,
            cli_after_user: Regex::new(&format!(
                r#"(?s)((?:^|\s)(?:(?:-u|-U|--user|--username){SEP}+(?:"[^"]*"|'[^']*'|[^\s"']+){SEP}+-p|(?:-D|--binddn|--bind-dn){SEP}+(?:"[^"]*=[^"]*"|'[^']*=[^']*'|[^\s"']*=[^\s"']*){SEP}+-w))({SEP}*)({SECRET_VALUE})"#
            ))?,
            cli_command: Regex::new(
                r"\b(?:(mysql|mysqldump|mysqladmin|mysqlimport|mysqlcheck|mysqlshow|mariadb|mariadb-dump|mariadb-admin|sshpass|useradd|usermod)|(redis-cli)|(ldap[a-z]*)|(ssh-keygen))\b[^\n|;&]*",
            )?,
            cli_command_flags: [
                Regex::new(&format!(r"(?s)(\s-p)({SEP}*)({SECRET_VALUE})"))?,
                Regex::new(&format!(r"(?s)(\s-a)({SEP}*)({SECRET_VALUE})"))?,
                Regex::new(&format!(r"(?s)(\s-w)({SEP}*)({SECRET_VALUE})"))?,
                Regex::new(&format!(r"(?s)(\s-[NP])({SEP}*)({SECRET_VALUE})"))?,
            ],
            cli_left: Regex::new(&format!(
                r#"(?i)(?:{CLI_FLAG}|{CLI_HEADER}|{CLI_AUTHORIZATION}){CLI_LEFT}|{CLI_USER}\\*["']?[^\s\x00"';<>|`]*:[^\s\x00"';<>|`]"#
            ))?,
            web_token: Regex::new(r"eyJ[A-Za-z0-9+/_-]{2,}=*(?:\.[A-Za-z0-9+/_-]*=*){0,4}")?,
            url_login: Regex::new(r"://[^/\s@]+@")?,
            mac: Regex::new(r"(?i)[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5,}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}")?,
            ipv4: Regex::new(
                r"(?i)(?:[0-9]{1,3}(?:\.|\[\.\]|\(\.\)|\[dot\])){3}[0-9]{1,3}(?:/[0-9]{1,2})?|\bip-(?:[0-9]{1,3}-){3}[0-9]{1,3}",
            )?,
            ipv6_run: Regex::new(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")?,
            // A port without brackets reads like one more group: it goes with the address.
            ipv6_tail: Regex::new(r"^(?::[0-9A-Fa-f]{1,4}\b)*(?:%[0-9A-Za-z_.~%-]+)?(?:/[0-9]{1,3})?")?,
            // How a link-local, a unique local and a mapped address begin.
            ipv6_left: Regex::new(r"(?i)(?:fe[89ab][0-9a-f]:|f[cd][0-9a-f]{2}:|::ffff:)(?:[0-9a-f:]*[0-9a-f])?")?,
            email: Regex::new(r"[\p{L}\p{N}._%+-]+@[\p{L}\p{N}._-]+")?,
            host: Regex::new(
                r"(?i)[\p{L}\p{N}_.-]*\.ts\.net[\p{L}\p{N}_.-]*|[\p{L}\p{N}_.-]*[\p{L}\p{N}_-]\.(?:local|lan|home\.arpa|internal|corp)\b",
            )?,
            home: Regex::new(r#"(/(?:home|Users)/)([^/\s"'<>]+)"#)?,
            hex: Regex::new(r"[0-9A-Fa-f]{40,}")?,
            blob: Regex::new(r"[A-Za-z0-9+/_=-]{40,}")?,
            url: Regex::new(r"(?i)\bhttp(s?)://")?,
            private_key_left: Regex::new(&pem_start)?,
        })
    }
}

fn rules() -> Result<&'static Rules> {
    static RULES: OnceLock<Option<Rules>> = OnceLock::new();
    RULES.get_or_init(|| Rules::new().ok()).as_ref().ok_or(reject("sanitized_export_rules"))
}

/// IPv6 addresses of `text`, with any zone and prefix length, and what only begins like one (then
/// without the address). A colon also separates times, keys, labels and paths of code, so this is
/// decided by parsing.
fn find_ipv6(text: &str, rules: &Rules) -> Vec<(Range<usize>, Option<IpAddr>)> {
    let mut out = Vec::new();
    for run in rules.ipv6_run.find_iter(text) {
        // Of `src:2001:db8::1` the `c` is no group: an address begins where a word does.
        let mut clean = Vec::new();
        parse_ipv6(text, run.range(), false, rules, &mut clean);
        // Only then one that a word runs into, such as `x2001:db8:0:0:0:0:0:1`.
        let mut from = run.start();
        for found in clean {
            parse_ipv6(text, from..found.0.start, true, rules, &mut out);
            from = found.0.end;
            out.push(found);
        }
        parse_ipv6(text, from..run.end(), true, rules, &mut out);
    }
    out.extend(rules.ipv6_left.find_iter(text).map(|m| (m.range(), None)));
    out.sort_by_key(|(range, _)| (range.start, Reverse(range.end)));
    out.dedup_by(|(next, next_address), (last, address)| {
        if next.end <= last.end {
            return true;
        }
        // What only begins like an address holds part of one: all of it goes.
        let overlap = next.start < last.end && (address.is_none() || next_address.is_none());
        if overlap {
            (last.end, *address) = (next.end, None);
        }
        overlap
    });
    out
}

/// The addresses of one `run` of hex digits, colons and dots: those that go on a word, or others.
fn parse_ipv6(
    text: &str,
    run: Range<usize>,
    inside_words: bool,
    rules: &Rules,
    out: &mut Vec<(Range<usize>, Option<IpAddr>)>,
) {
    const LONGEST: usize = 45;
    // Of a run every byte is ASCII.
    let mut start = run.start;
    'run: while start < run.end {
        if glued(text, start) != inside_words {
            start += 1;
            continue;
        }
        for end in (start + 2..=run.end.min(start + LONGEST)).rev() {
            let Some(Ok(address)) = text.get(start..end).map(str::parse::<Ipv6Addr>) else { continue };
            // `std::fmt` holds `d::f`.
            let digits = text.get(start..end).unwrap_or_default().bytes().filter(u8::is_ascii_hexdigit).count();
            if digits == 0 || (digits < 6 && !stands_alone(text, &(start..end))) {
                continue;
            }
            let tail = text.get(end..).and_then(|t| rules.ipv6_tail.find(t)).map_or(0, |m| m.end());
            out.push((start..end + tail, Some(IpAddr::V6(address))));
            start = end + tail;
            continue 'run;
        }
        start += 1;
    }
}

/// Replaces names and patterns, and counts what it replaced.
struct Scrubber<'a> {
    names: &'a Names<'a>,
    rules: &'static Rules,
    counts: BTreeMap<&'static str, u64>,
}

impl<'a> Scrubber<'a> {
    fn new(names: &'a Names) -> Result<Self> {
        Ok(Scrubber { names, rules: rules()?, counts: BTreeMap::new() })
    }

    fn count(&mut self, what: &'static str, n: usize) {
        if n > 0 {
            *self.counts.entry(what).or_default() += n as u64;
        }
    }

    /// Replace every match of `rule`; `with` may decline one.
    fn rule(
        &mut self,
        text: String,
        rule: &Regex,
        what: &'static str,
        with: impl Fn(&Captures<'_>) -> Option<String>,
    ) -> String {
        let mut n = 0;
        let out = rule.replace_all(&text, |c: &Captures<'_>| match with(c) {
            Some(replacement) => {
                n += 1;
                replacement
            }
            None => c.get(0).map_or(String::new(), |m| m.as_str().to_owned()),
        });
        let out = out.into_owned();
        self.count(what, n);
        out
    }

    fn address(&mut self, address: Option<IpAddr>) -> String {
        match address.and_then(|a| self.names.address(&a.to_canonical())) {
            Some(pseudonym) => {
                self.count(Kind::Ip.counted(), 1);
                pseudonym.clone()
            }
            None => {
                self.count("addresses", 1);
                "[REDACTED-IP]".to_owned()
            }
        }
    }

    fn splice(&mut self, text: &str, found: Vec<(Range<usize>, Option<IpAddr>)>) -> String {
        let mut out = String::with_capacity(text.len());
        let mut from = 0;
        for (range, address) in found {
            out.push_str(text.get(from..range.start).unwrap_or_default());
            out.push_str(&self.address(address));
            from = range.end;
        }
        out.push_str(text.get(from..).unwrap_or_default());
        out
    }

    fn addresses(&mut self, text: String) -> String {
        let rules = self.rules;
        // Match a whole scoped address before any run of six two-digit groups
        // inside it can be mistaken for a MAC address.
        let text = self.splice(&text, find_ipv6(&text, rules));
        let text = self.rule(text, &rules.mac, "hardware_addresses", |_| Some("[REDACTED-MAC]".to_owned()));
        let found = rules.ipv4.find_iter(&text).map(|m| {
            let plain: String = m.as_str().chars().filter(|c| c.is_ascii_digit() || matches!(c, '.' | '/')).collect();
            (m.range(), bare_address(&plain))
        });
        let found = found.collect();
        self.splice(&text, found)
    }

    fn known(&mut self, text: String) -> String {
        let names = self.names;
        let patterns = names.patterns();
        if patterns.is_empty() {
            return text;
        }
        let mut out = String::with_capacity(text.len());
        let (mut copied, mut from) = (0, 0);
        // The next match of each expression. Each is one alternation of plain words, so a match
        // that starts at `from` or later is still the next one from `from`.
        let mut next: Vec<Option<regex::Match<'_>>> = patterns.iter().map(|p| p.find_at(&text, 0)).collect();
        loop {
            for (pattern, found) in patterns.iter().zip(next.iter_mut()) {
                if found.is_some_and(|m| m.start() < from) {
                    *found = pattern.find_at(&text, from);
                }
            }
            // As one alternation of all the names, longest first, would find it: the leftmost
            // match, and of two that start there the longer; of two alike, the case's own.
            let Some(m) = next.iter().flatten().copied().min_by_key(|m| (m.start(), Reverse(m.len()))) else { break };
            let replacement = names.replacement(&m.as_str().to_lowercase());
            if let Some((kind, pseudonym)) = replacement.filter(|_| stands_alone(&text, &m.range())) {
                out.push_str(text.get(copied..m.start()).unwrap_or_default());
                out.push_str(pseudonym);
                self.count(kind.counted(), 1);
                (copied, from) = (m.end(), m.end());
            } else {
                // On by one character: another name may begin inside this one.
                from = m.start() + m.as_str().chars().next().map_or(1, char::len_utf8);
            }
        }
        out.push_str(text.get(copied..).unwrap_or_default());
        out
    }

    /// One text field. Secrets first, while they are still whole.
    fn scrub(&mut self, text: &str) -> String {
        let (r, names) = (self.rules, self.names);
        let mark = |marker: &'static str| move |_: &Captures<'_>| Some(marker.to_owned());
        let mut t = text.to_owned();
        t = self.rule(t, &r.public_key, "keys", mark("[REDACTED-KEY]"));
        t = self.rule(t, &r.bearer, "secrets", mark("[REDACTED-SECRET]"));
        t = self.rule(t, &r.secret, "secrets", |c| {
            let part = |i| c.get(i).map_or("", |m| m.as_str());
            Some(format!("{}{}[REDACTED-SECRET]", part(1), part(2)))
        });
        // A secret given to a flag after a blank (`--password x`, `curl -u name:x`): the flag
        // stays readable. A value that is a marker already was counted where it was replaced.
        let flag_value = |c: &Captures<'_>| {
            let (flag, value) = (c.get(1)?.as_str(), c.get(2)?.as_str());
            (!is_marker(value)).then(|| format!("{flag}[REDACTED-SECRET]"))
        };
        t = self.rule(t, &r.cli_secret, "secrets", flag_value);
        t = self.rule(t, &r.cli_login, "secrets", flag_value);
        t = self.rule(t, &r.cli_after_user, "secrets", flag_blank_value);
        t = self.commands(t);
        t = self.rule(t, &r.url_login, "secrets", mark("://[REDACTED-SECRET]@"));
        // Run JWT and Base64 pair scrubbing before IPv6 splicing so compressed IPv6
        // addresses or `ipv6_left` prefixes (`2001:db8::10:eyJ...`, `fd00:dXNl...`)
        // cannot consume leading hex characters of a credential. Skip matches wholly
        // contained inside a `find_ipv6()` span (e.g., `aD1A` hextet or scoped token)
        // so `addresses()` removes the entire IPv6 address and any `%XX` suffix intact.
        let ipv6 = find_ipv6(&t, r);
        t = self.rule(t, &r.web_token, "secrets", |c| {
            let m = c.get(0)?;
            (!contained_in_ranges(&ipv6, m)).then(|| "[REDACTED-SECRET]".to_owned())
        });
        let ipv6 = find_ipv6(&t, r);
        t = self.rule(t, &r.base64_word, "secrets", |c| {
            let m = c.get(0)?;
            (encoded_pair(m.as_str()) && !contained_in_ranges(&ipv6, m)).then(|| "[REDACTED-SECRET]".to_owned())
        });
        t = self.addresses(t);
        t = self.known(t);
        t = self.rule(t, &r.email, "email_addresses", mark("[REDACTED-EMAIL]"));
        t = self.rule(t, &r.host, "host_names", mark("[REDACTED-HOST]"));
        t = self.rule(t, &r.home, "accounts", |c| {
            let part = |i| c.get(i).map_or("", |m| m.as_str());
            // Unless it was replaced already. An account may itself be called `user-…`.
            let replaced = names.all_known().any(|k| k.pseudonym == part(2));
            (!replaced).then(|| format!("{}[REDACTED-USER]", part(1)))
        });
        t = self.rule(t, &r.hex, "long_hex", mark("[REDACTED-HEX]"));
        t = self.rule(t, &r.blob, "secrets", |c| {
            let blob = c.get(0)?.as_str();
            let mixed = [u8::is_ascii_uppercase, u8::is_ascii_lowercase, u8::is_ascii_digit];
            mixed.iter().all(|class| blob.as_bytes().iter().any(class)).then(|| "[REDACTED-SECRET]".to_owned())
        });
        // Nothing in the report should invite a click.
        self.rule(t, &r.url, "links", |c| Some(format!("hxxp{}://", c.get(1).map_or("", |m| m.as_str()))))
    }

    /// The passwords of the short flags of a command that takes one (`mysql -u a -pX`,
    /// `sshpass -p X`, `ldapsearch -w X`): every one of them up to the end of the command.
    fn commands(&mut self, text: String) -> String {
        let r = self.rules;
        let n = std::cell::Cell::new(0usize);
        let out = r.cli_command.replace_all(&text, |c: &Captures<'_>| {
            let whole = c.get(0).map_or("", |m| m.as_str());
            let Some(flags) = command_flags(r, c) else { return whole.to_owned() };
            flags
                .replace_all(whole, |f: &Captures<'_>| {
                    flag_blank_value(f).inspect(|_| n.set(n.get() + 1)).unwrap_or_else(|| {
                        f.get(0).map_or(String::new(), |m| m.as_str().to_owned())
                    })
                })
                .into_owned()
        });
        let out = out.into_owned();
        self.count("secrets", n.get());
        out
    }

    /// Scrub PEM blocks before splitting the report back into its fields. Normalization
    /// removes NULs, so a stored value cannot forge the internal separator. Keep one
    /// separator per input boundary even when an entire record lies inside a block.
    ///
    /// `extra` texts are scrubbed with the same names, after the fields of the document.
    fn scrub_fields(&mut self, d: &mut SanitizedDocument, extra: &mut [Option<String>]) -> Result<()> {
        let r = self.rules;
        let fields: Vec<_> = [&mut d.state, &mut d.severity]
            .into_iter()
            .chain(&mut d.rule_codes)
            .chain(&mut d.summary_lines)
            .chain(&mut d.ai_verdict_summary)
            .chain(&mut d.timeline_notes)
            .chain(extra.iter_mut().flatten())
            .collect();
        let mut joined = String::new();
        let mut withhold = Vec::with_capacity(fields.len());
        for (i, field) in fields.iter().enumerate() {
            if i != 0 {
                joined.push('\0');
            }
            let clear = normalize(field, r);
            // Decoding can introduce a space or a quote in the middle of an unquoted
            // credential. Never expose the tail by guessing the new value boundary.
            let ambiguous = clear.as_ref().is_none_or(|t| {
                (t != *field || r.encoded.is_match(field))
                    && (r.secret.is_match(t)
                        || r.cli_secret.is_match(t)
                        || r.cli_login.is_match(t)
                        || r.cli_after_user.is_match(t)
                        || command_secret(r, t)
                        || r.bearer.is_match(t)
                        || r.url_login.is_match(t)
                        || r.url_login.is_match(field))
            });
            withhold.push(ambiguous);
            // A key may start in a withheld field. Keep its delimiters for the joined pass.
            joined.push_str(&clear.unwrap_or_else(|| visible(field)));
        }
        let joined = self.rule(joined, &r.private_key, "keys", |c| {
            let boundaries = c.get(0)?.as_str().matches('\0').count();
            Some(format!("[REDACTED-KEY]{}", "\0".repeat(boundaries)))
        });
        let mut parts = joined.split('\0');
        for (field, ambiguous) in fields.into_iter().zip(withhold) {
            let part = parts.next().ok_or(reject(LEAK))?;
            *field = if ambiguous {
                self.count("secrets", 1);
                "[REDACTED-SECRET]".to_owned()
            } else {
                self.scrub(part)
            };
        }
        if parts.next().is_some() {
            return Err(reject(LEAK));
        }
        for list in [&mut d.rule_codes, &mut d.summary_lines, &mut d.timeline_notes] {
            list.retain(|t| !t.trim().is_empty());
        }
        Ok(())
    }
}

/// A value that is only a marker, perhaps in quotes: what an earlier rule wrote.
fn is_marker(value: &str) -> bool {
    MARKERS.contains(&value.trim_matches(|c| matches!(c, '"' | '\'' | '\\')))
}

/// The flag (1) and the blanks (2) of a password flag, and `[REDACTED-SECRET]` for its value (3).
fn flag_blank_value(c: &Captures<'_>) -> Option<String> {
    let part = |i| c.get(i).map_or("", |m| m.as_str());
    (!is_marker(part(3))).then(|| format!("{}{}[REDACTED-SECRET]", part(1), part(2)))
}

/// The password flags of the command [`Rules::cli_command`] found.
fn command_flags<'r>(rules: &'r Rules, c: &Captures<'_>) -> Option<&'r Regex> {
    (1..=rules.cli_command_flags.len()).find(|&i| c.get(i).is_some()).and_then(|i| rules.cli_command_flags.get(i - 1))
}

/// A password of a short flag of a command that takes one is in `text`.
fn command_secret(rules: &Rules, text: &str) -> bool {
    rules.cli_command.captures_iter(text).any(|c| {
        let whole = c.get(0).map_or("", |m| m.as_str());
        command_flags(rules, &c).is_some_and(|flags| flags.captures_iter(whole).any(|f| flag_blank_value(&f).is_some()))
    })
}

/// Whether `m` lies wholly within one of the sorted, deduped IPv6 spans.
fn contained_in_ranges(ranges: &[(Range<usize>, Option<IpAddr>)], m: regex::Match<'_>) -> bool {
    let idx = ranges.partition_point(|(r, _)| r.end < m.end());
    ranges.get(idx).is_some_and(|(r, _)| r.start <= m.start() && r.end >= m.end())
}

/// Every JSON object key serialized by [`Rendered`], [`SanitizedDocument`], and
/// `redaction_counts`. Only these exact keys may be ignored by [`verify_sanitized_bytes`],
/// and never when immediately followed by `:` (which would split a `::` IPv6 address).
const JSON_KEYS: [&str; 31] = [
    r#""schema":"#,
    r#""notice":"#,
    r#""limitation":"#,
    r#""case_id":"#,
    r#""state":"#,
    r#""severity":"#,
    r#""created_utc":"#,
    r#""updated_utc":"#,
    r#""rule_codes":"#,
    r#""host_label":"#,
    r#""source_ips":"#,
    r#""usernames":"#,
    r#""summary_lines":"#,
    r#""ai_verdict_summary":"#,
    r#""timeline_notes":"#,
    r#""evidence_digest":"#,
    r#""redaction_counts":"#,
    r#""export_sha256":"#,
    r#""accounts":"#,
    r#""addresses":"#,
    r#""email_addresses":"#,
    r#""hardware_addresses":"#,
    r#""host_names":"#,
    r#""keys":"#,
    r#""known_accounts":"#,
    r#""known_addresses":"#,
    r#""known_hosts":"#,
    r#""known_site_terms":"#,
    r#""links":"#,
    r#""long_hex":"#,
    r#""secrets":"#,
];

fn strip_known_json_keys(text: &str) -> String {
    let mut out = text.to_owned();
    for key in JSON_KEYS {
        if !out.contains(key) {
            continue;
        }
        let mut next = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some((before, after)) = rest.split_once(key) {
            next.push_str(before);
            if before.ends_with('\\') || after.starts_with(':') {
                next.push_str(key);
            } else {
                next.push(' ');
            }
            rest = after;
        }
        next.push_str(rest);
        out = next;
    }
    out
}

/// Every marker [`Scrubber::scrub`] writes.
const MARKERS: [&str; 8] = [
    "[REDACTED-KEY]",
    "[REDACTED-SECRET]",
    "[REDACTED-MAC]",
    "[REDACTED-IP]",
    "[REDACTED-EMAIL]",
    "[REDACTED-HOST]",
    "[REDACTED-USER]",
    "[REDACTED-HEX]",
];

// ------------------------------------------------------------------- check

/// What must not be in a rendered export. Holds the raw names of the case; `Debug` shows none.
#[derive(Clone)]
pub struct LeakGuard {
    /// Account and host names, each spelled as JSON and HTML spell it too, in sets of at most
    /// [`NAMES_PER_SET`]. A batch's shared site terms are sets of their own, made once and
    /// shared by the guard of every case of the batch.
    names: Vec<Arc<NameSet>>,
    /// Addresses, lowercase: as given, and without a zone or a prefix length.
    addresses: Vec<String>,
    /// What may look like a name and is none.
    pseudonyms: BTreeSet<String>,
}

/// Most names in one [`NameSet`]: a bound on the size of one expression.
const NAMES_PER_SET: usize = 64;

/// Names that must not survive, searched for together.
struct NameSet {
    /// Every spelling of every name of the set, longest first: one search finds where any of
    /// them is.
    any: Arc<Regex>,
    /// One expression per name, all its spellings: `(?i)` and the spellings, as the guard has
    /// always searched for one name.
    each: Vec<String>,
    /// [`Self::each`], made the first time it is needed.
    made: OnceLock<Option<Vec<Regex>>>,
}

impl NameSet {
    /// The set of `names`. An expression of `ready` with the same source is used, not made again:
    /// the scrub of a case searches for a plain lowercase name, such as its id, as its guard does.
    fn new(names: &[[String; 3]], ready: &[(String, Arc<Regex>)]) -> Result<Self> {
        let mut all: Vec<&String> = names.iter().flatten().collect();
        all.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        all.dedup();
        let any: Vec<String> = all.iter().map(|s| regex::escape(s)).collect();
        let any = format!("(?i){}", any.join("|"));
        let any = match ready.iter().find(|(source, _)| *source == any) {
            Some((_, pattern)) => Arc::clone(pattern),
            None => Arc::new(name_regex(&any).map_err(|_| reject(LIMIT))?),
        };
        let each = names
            .iter()
            .map(|spelled| {
                let any: Vec<String> = spelled.iter().map(|s| regex::escape(s)).collect();
                format!("(?i){}", any.join("|"))
            })
            .collect();
        Ok(NameSet { any, each, made: OnceLock::new() })
    }

    /// One of the names stands alone somewhere in `text`.
    fn survives(&self, text: &str) -> bool {
        let mut from = 0;
        let mut inside_a_word = false;
        while let Some(m) = self.any.find_at(text, from) {
            if stands_alone(text, &m.range()) {
                return true;
            }
            inside_a_word = true;
            from = m.start() + m.as_str().chars().next().map_or(1, char::len_utf8);
        }
        // No name is anywhere in the text: none survives. A name found only inside a longer
        // word: one search for all of them reads the longest at each place, and a shorter one
        // may stand alone where a longer one does not. Then each name on its own, as before.
        // One that cannot be made is a survivor.
        inside_a_word
            && self
                .made
                .get_or_init(|| self.each.iter().map(|p| name_regex(p).ok()).collect())
                .as_ref()
                .is_none_or(|each| each.iter().any(|name| survives(name, text)))
    }
}

/// `name` stands alone somewhere in `text`.
fn survives(name: &Regex, text: &str) -> bool {
    let mut from = 0;
    while let Some(m) = name.find_at(text, from) {
        if stands_alone(text, &m.range()) {
            return true;
        }
        from = m.start() + m.as_str().chars().next().map_or(1, char::len_utf8);
    }
    false
}

impl fmt::Debug for LeakGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeakGuard").finish_non_exhaustive()
    }
}

impl LeakGuard {
    /// The guard of an export made from `input` with `salt`.
    pub fn new(input: &SanitizedExportInput, salt: &[u8; 32]) -> Result<Self> {
        input.check()?;
        Self::of(&Names::new(input, &[], salt)?, None)
    }

    /// The guard of `names`' own names. Not of its shared ones: [`Self::join`] adds their guard.
    /// With `made`, the sets of names a case shares with others of its batch are made once.
    fn of(names: &Names, made: Option<&Made>) -> Result<Self> {
        let mut guard = LeakGuard { names: Vec::new(), addresses: Vec::new(), pseudonyms: BTreeSet::new() };
        // Those that come back case after case, and those of this case alone.
        let (mut kept, mut apart): (Vec<[String; 3]>, Vec<[String; 3]>) = (Vec::new(), Vec::new());
        for known in &names.known {
            guard.pseudonyms.insert(known.pseudonym.clone());
            if let Some(address) = bare_address(&known.raw) {
                guard.addresses.push(known.raw.to_lowercase());
                guard.addresses.push(address.to_string());
            } else if known.raw.chars().nth(MIN_AUDITED_CHARS - 1).is_some() {
                let json = serde_json::to_string(&known.raw).map_err(|_| reject(INPUT))?;
                let spelled = [known.raw.clone(), json.trim_matches('"').to_owned(), escape(&known.raw)];
                let list = if known.apart { &mut apart } else { &mut kept };
                if !list.contains(&spelled) {
                    list.push(spelled);
                }
            }
        }
        for (list, made) in [(kept, made), (apart, None)] {
            for set in list.chunks(NAMES_PER_SET) {
                guard.names.push(match made {
                    Some(made) => made.set(set, &names.patterns)?,
                    None => Arc::new(NameSet::new(set, &names.patterns)?),
                });
            }
        }
        Ok(guard)
    }

    /// This guard and `other`'s: every name, address and pseudonym of both.
    fn join(&mut self, other: &LeakGuard) {
        self.names.extend(other.names.iter().cloned());
        self.addresses.extend(other.addresses.iter().cloned());
        self.pseudonyms.extend(other.pseudonyms.iter().cloned());
    }
}

/// Read a rendered export, JSON or HTML, as somebody else would receive it. Refuses it
/// (`sanitized_export_leak`) if a known name of the case or a private pattern is still there.
/// Oversized direct calls return `sanitized_export_limit` before any decoding or allocation.
///
/// What an export always says (its keys, headings, pseudonyms and markers) is put aside first:
/// the heading "Host" is no leak of a machine called `host`.
pub fn verify_sanitized_bytes(rendered: &[u8], guard: &LeakGuard) -> Result<()> {
    let (text, json, rules) = received(rendered)?;
    if shows_past_own(&text, json, guard, rules)? { Err(reject(LEAK)) } else { Ok(()) }
}

/// [`verify_sanitized_bytes`] with `guard`, and whether the same bytes would pass it with `also`
/// too, reading them once. Refuses as it does with `guard`; `false` where they would be refused
/// with `also`. The two checks differ only in the names and the pseudonyms of their guards: what
/// is read before those is read once, as it would be read for either.
pub(crate) fn verify_sanitized_bytes_also(rendered: &[u8], guard: &LeakGuard, also: &LeakGuard) -> Result<bool> {
    let (text, json, rules) = received(rendered)?;
    if shows_past_own(&text, json, guard, rules)? {
        return Err(reject(LEAK));
    }
    Ok(shows_past_own(&text, json, also, rules).is_ok_and(|shows| !shows))
}

/// What [`verify_sanitized_bytes`] reads of `rendered` whatever the guard: refused where a
/// pattern alone finds a leak; else the text with what an export always says put aside, whether
/// it is JSON, and the rules it was read with.
fn received(rendered: &[u8]) -> Result<(String, bool, &'static Rules)> {
    // Also bound direct callers. This allows the template, pseudonyms, markers, and
    // worst-case character escaping from a MAX_TEXT_BYTES input.
    if rendered.len() > 16 * MAX_TEXT_BYTES {
        return Err(reject(LIMIT));
    }
    let rules = rules()?;
    let text = std::str::from_utf8(rendered).map_err(|_| reject(LEAK))?;
    let json = text.trim_start().starts_with('{');
    let html = !json && text.contains('<');
    if html && !only_report_markup(text) {
        return Err(reject(LEAK));
    }
    let clear = strip_markers_for_assignment(&normalize(&unescaped(text), rules).ok_or(reject(LEAK))?);
    if rules.assignment_left.is_match(&clear) || rules.cli_left.is_match(&clear) {
        return Err(reject(LEAK));
    }
    let mut text = if json {
        let stripped = strip_known_json_keys(text);
        let clear_after_keys =
            strip_markers_for_assignment(&normalize(&unescaped(&stripped), rules).ok_or(reject(LEAK))?);
        if rules.assignment_left.is_match(&clear_after_keys) || rules.cli_left.is_match(&clear_after_keys) {
            return Err(reject(LEAK));
        }
        stripped
    } else {
        text.to_owned()
    };
    for own in FIXED.iter().chain(&HEADINGS).chain(&MARKERS) {
        // Only where it is: every replacement is a new copy of the whole text.
        if text.contains(own) {
            text = text.replace(own, " ");
        }
    }
    Ok((text, json, rules))
}

/// With `guard`'s pseudonyms put aside too, a known name of `guard`, an address or a private
/// pattern is still in `text` (as [`received`] gives it).
fn shows_past_own(text: &str, json: bool, guard: &LeakGuard, rules: &Rules) -> Result<bool> {
    let mut text = text.to_owned();
    for own in &guard.pseudonyms {
        if text.contains(own.as_str()) {
            text = text.replace(own.as_str(), " ");
        }
    }
    // JSON writes the line break before a name as `\n`, which reads like one letter more of it.
    let read = normalize(&unescaped(&text), rules).ok_or(reject(LEAK))?;
    // And like a letter before `@` or `.local`. What is JSON has no other text than the one read.
    Ok(leaks(&text, guard, rules)
        || leaks(&read, guard, rules)
        || leaks_names_of(&read, rules)
        || (!json && leaks_names_of(&text, rules)))
}

/// Replace complete redaction markers with NUL (which `visible()` removes from all input)
/// so `assignment_left` never trips on `[REDACTED-*]` while still catching bracketed,
/// parenthesized or forged values like `password=[leaked]` or `password=[REDACTED-SECRET]leaked`.
fn strip_markers_for_assignment(text: &str) -> String {
    let mut out = text.to_owned();
    for marker in MARKERS {
        if !out.contains(marker) {
            continue;
        }
        let mut next = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some((before, after)) = rest.split_once(marker) {
            next.push_str(before);
            let terminated = after
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '<' | '>' | ')' | '}' | ']'));
            if terminated {
                next.push('\0');
            } else {
                next.push_str(marker);
            }
            rest = after;
        }
        next.push_str(rest);
        out = next;
    }
    out
}

/// A known name, an address or a credential is in `text`.
fn leaks(text: &str, guard: &LeakGuard, rules: &Rules) -> bool {
    let lower = text.to_lowercase();
    let patterns =
        [&rules.ipv4, &rules.mac, &rules.private_key_left, &rules.public_key, &rules.bearer_left, &rules.web_token];
    guard.names.iter().any(|set| set.survives(text))
        || guard.addresses.iter().any(|a| lower.contains(a))
        || patterns.iter().any(|r| r.is_match(text))
        || rules.base64_word.find_iter(text).any(|m| encoded_pair(m.as_str()))
        || !find_ipv6(text, rules).is_empty()
        || lower.contains(".ts.net")
}

/// A private host name, an e-mail address or the login of a link is in `text`.
fn leaks_names_of(text: &str, rules: &Rules) -> bool {
    [&rules.host, &rules.email, &rules.url_login].iter().any(|r| r.is_match(text))
}

// ------------------------------------------------------------------ export

/// What an export says. Everything in it has been through the scrubber.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SanitizedDocument {
    pub schema: &'static str,
    pub notice: &'static str,
    pub limitation: &'static str,
    pub case_id: String,
    pub state: String,
    pub severity: String,
    /// Unix seconds.
    pub created_utc: Option<i64>,
    /// Unix seconds.
    pub updated_utc: Option<i64>,
    pub rule_codes: Vec<String>,
    /// A pseudonym.
    pub host_label: Option<String>,
    /// Pseudonyms.
    pub source_ips: Vec<String>,
    /// Pseudonyms.
    pub usernames: Vec<String>,
    pub summary_lines: Vec<String>,
    pub ai_verdict_summary: Option<String>,
    pub timeline_notes: Vec<String>,
    pub evidence_digest: Option<String>,
    /// How many of each kind were replaced.
    pub redaction_counts: BTreeMap<&'static str, u64>,
}

/// One sanitized case, ready to be rendered. Only [`sanitize_incident`] and
/// [`export_from_case_id`] make one, and only if both renderings passed the check.
#[derive(Clone, Debug)]
pub struct SanitizedIncidentExport {
    document: SanitizedDocument,
    sha256: String,
    guard: LeakGuard,
}

/// Sanitize one case. `salt` must be random and new for every export; all zeros is refused.
pub fn sanitize_incident(input: &SanitizedExportInput, salt: &[u8; 32]) -> Result<SanitizedIncidentExport> {
    build(input, &[], salt)
}

/// The document of `input` before it is scrubbed: its known names already shown as pseudonyms.
fn unscrubbed(input: &SanitizedExportInput, names: &Names) -> SanitizedDocument {
    let pseudonyms = |given: &[String]| {
        let mut seen = BTreeSet::new();
        given.iter().filter_map(|n| names.shown(n)).filter(|p| seen.insert(p.clone())).collect::<Vec<_>>()
    };
    SanitizedDocument {
        schema: SANITIZED_EXPORT_SCHEMA,
        notice: NOTICE,
        limitation: LIMITATION,
        case_id: input.case_id.clone(),
        state: input.state.clone(),
        severity: input.severity.clone(),
        created_utc: input.created_utc,
        updated_utc: input.updated_utc,
        rule_codes: input.rule_codes.clone(),
        host_label: input.host_label.as_deref().and_then(|h| names.shown(h)),
        source_ips: pseudonyms(&input.source_ips),
        usernames: pseudonyms(&input.usernames),
        summary_lines: input.summary_lines.clone(),
        ai_verdict_summary: input.ai_verdict_summary.clone(),
        timeline_notes: input.timeline_notes.clone(),
        evidence_digest: input.evidence_digest.clone(),
        redaction_counts: BTreeMap::new(),
    }
}

fn build(input: &SanitizedExportInput, further: &[(Kind, String)], salt: &[u8; 32]) -> Result<SanitizedIncidentExport> {
    input.check()?;
    let names = Names::new(input, further, salt)?;
    let mut scrubber = Scrubber::new(&names)?;
    let mut document = unscrubbed(input, &names);
    scrubber.scrub_fields(&mut document, &mut [])?;
    for (kind, shown) in [
        (Kind::Host, usize::from(document.host_label.is_some())),
        (Kind::Ip, document.source_ips.len()),
        (Kind::User, document.usernames.len()),
    ] {
        scrubber.count(kind.counted(), shown);
    }
    document.redaction_counts = scrubber.counts;
    let sha256 = spud_proto::digest(&document).map_err(|_| reject(INPUT))?.as_str().to_owned();
    let export = SanitizedIncidentExport { document, sha256, guard: LeakGuard::of(&names, None)? };
    export.to_json_bytes()?;
    export.to_standalone_html()?;
    Ok(export)
}

/// One case and further texts, scrubbed with the same names, for [`crate::community_share`].
/// Nothing in it has been rendered or checked yet: the caller renders and checks.
pub(crate) struct ScrubbedCase {
    /// `redaction_counts` counts what was replaced in the texts only, not the pseudonyms of the
    /// host, address and account fields.
    pub(crate) document: SanitizedDocument,
    /// The further texts, in the order given.
    pub(crate) extra: Vec<Option<String>>,
    /// The guard of the case, its site terms included.
    pub(crate) guard: LeakGuard,
}

/// Scrub `input` and `extra` with the known names of `input`, `site_terms`, the case id (a site
/// term too) and the `shared` terms of its batch. A site term is replaced by [`SITE_PSEUDONYM`]
/// wherever it stands alone, and the guard refuses a survivor. `shared` must have been made with
/// `salt`.
pub(crate) fn scrub_case(
    input: &SanitizedExportInput,
    site_terms: &[String],
    shared: Option<&SharedTerms>,
    mut extra: Vec<Option<String>>,
    salt: &[u8; 32],
) -> Result<ScrubbedCase> {
    input.check()?;
    let extra_bytes: usize = extra.iter().flatten().map(String::len).sum();
    // With the case id, at most MAX_ITEMS site terms.
    if site_terms.len() >= MAX_ITEMS || extra.len() > MAX_ITEMS || extra_bytes > MAX_TEXT_BYTES {
        return Err(reject(LIMIT));
    }
    // Another salt would give the case's addresses other pseudonyms than the shared ones.
    if shared.is_some_and(|s| s.salt != *salt) {
        return Err(reject(INPUT));
    }
    let mut further: Vec<(Kind, String, bool)> = site_terms.iter().map(|t| (Kind::Site, t.clone(), false)).collect();
    // The case id: in a batch, the one name no other case has.
    further.push((Kind::Site, input.case_id.clone(), shared.is_some()));
    let names = Names::of_case(input, &further, salt, shared)?;
    let mut scrubber = Scrubber::new(&names)?;
    let mut document = unscrubbed(input, &names);
    scrubber.scrub_fields(&mut document, &mut extra)?;
    document.redaction_counts = scrubber.counts;
    let mut guard = LeakGuard::of(&names, shared.map(|s| &s.made))?;
    if let Some(shared) = shared {
        guard.join(&shared.guard);
    }
    Ok(ScrubbedCase { document, extra, guard })
}

/// `text` as the check reads it: JSON escapes read, transport encodings decoded, hidden
/// characters removed. `None` where that is ambiguous.
pub(crate) fn clear_text(text: &str) -> Option<String> {
    normalize(&unescaped(text), rules().ok()?)
}

#[derive(Serialize)]
struct Rendered<'a> {
    #[serde(flatten)]
    document: &'a SanitizedDocument,
    export_sha256: &'a str,
}

impl SanitizedIncidentExport {
    /// What the export says.
    pub fn document(&self) -> &SanitizedDocument {
        &self.document
    }

    /// SHA-256 of the canonical JSON of the document without its `export_sha256`. It finds a
    /// changed report; it does not say who made it.
    pub fn export_sha256(&self) -> &str {
        &self.sha256
    }

    /// The document as JSON, checked.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        let rendered = Rendered { document: &self.document, export_sha256: &self.sha256 };
        let bytes = serde_json::to_vec_pretty(&rendered).map_err(|_| reject(INPUT))?;
        verify_sanitized_bytes(&bytes, &self.guard)?;
        Ok(bytes)
    }

    /// The document as one HTML page, checked: no script, no link, nothing loaded.
    pub fn to_standalone_html(&self) -> Result<String> {
        let html = self.render();
        verify_sanitized_bytes(html.as_bytes(), &self.guard)?;
        Ok(html)
    }

    fn render(&self) -> String {
        let d = &self.document;
        let mut page = String::from(HEAD);
        page.push_str(FACTS);
        for (heading, value) in [
            ("<dt>Case</dt>", d.case_id.clone()),
            ("<dt>State</dt>", d.state.clone()),
            ("<dt>Severity</dt>", d.severity.clone()),
            ("<dt>Created</dt>", d.created_utc.map(utc).unwrap_or_default()),
            ("<dt>Updated</dt>", d.updated_utc.map(utc).unwrap_or_default()),
            ("<dt>Rules</dt>", d.rule_codes.join(", ")),
            ("<dt>Host</dt>", d.host_label.clone().unwrap_or_default()),
            ("<dt>Addresses</dt>", d.source_ips.join(", ")),
            ("<dt>Accounts</dt>", d.usernames.join(", ")),
            ("<dt>Evidence digest</dt>", d.evidence_digest.clone().unwrap_or_default()),
        ] {
            fact(&mut page, heading, &value);
        }
        page.push_str("</dl>\n");
        list(&mut page, "<h2>Summary</h2>", &d.summary_lines);
        if let Some(verdict) = &d.ai_verdict_summary {
            page.push_str("<h2>AI review</h2>");
            page.push_str(AI_NOTE);
            page.push_str(&format!("<p>{}</p>\n", escape(verdict)));
        }
        list(&mut page, "<h2>Timeline</h2>", &d.timeline_notes);
        page.push_str("<h2>What was removed</h2>");
        page.push_str(FACTS);
        for (what, n) in &d.redaction_counts {
            let heading = match *what {
                "known_hosts" => "<dt>Known hosts</dt>",
                "known_addresses" => "<dt>Known addresses</dt>",
                "known_accounts" => "<dt>Known accounts</dt>",
                "known_site_terms" => "<dt>Site terms</dt>",
                "addresses" => "<dt>Other addresses</dt>",
                "hardware_addresses" => "<dt>Hardware addresses</dt>",
                "host_names" => "<dt>Private host names</dt>",
                "email_addresses" => "<dt>E-mail addresses</dt>",
                "accounts" => "<dt>Home folders</dt>",
                "keys" => "<dt>Keys</dt>",
                "long_hex" => "<dt>Long hex strings</dt>",
                "links" => "<dt>Links made inactive</dt>",
                _ => "<dt>Secrets</dt>",
            };
            fact(&mut page, heading, &n.to_string());
        }
        fact(&mut page, "<dt>Export SHA-256</dt>", &self.sha256);
        page.push_str("</dl>\n");
        page.push_str(FOOT);
        page
    }
}

/// Everything before the facts.
const HEAD: &str = "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
<meta name=\"referrer\" content=\"no-referrer\">\n<title>Sanitized incident report</title>\n<style>\n\
:root{color-scheme:light}\n\
*{box-sizing:border-box}\n\
body{margin:0;background:#fff;color:#1b1f24;font:16px/1.5 system-ui,sans-serif}\n\
main{max-width:46rem;margin:0 auto;padding:2rem 1rem}\n\
h1{font-size:1.6rem;line-height:1.2;margin:0 0 1rem}\n\
h2{font-size:1.1rem;margin:2rem 0 .5rem;break-after:avoid}\n\
p,li,dd{overflow-wrap:anywhere;white-space:pre-line}\n\
.note{border-left:4px solid #57606a;margin:0 0 1rem;padding:.25rem .75rem;color:#424a53}\n\
dl{display:grid;grid-template-columns:minmax(8rem,auto) 1fr;gap:.35rem 1rem;margin:0}\n\
dt{color:#57606a}\n\
dd{margin:0}\n\
ul{margin:0;padding-left:1.25rem}\n\
@media print{@page{margin:18mm}body{font-size:11pt}main{max-width:none;padding:0}li,dt,dd{break-inside:avoid}}\n\
</style>\n</head>\n<body>\n<main>\n<h1>Sanitized incident report</h1>\n\
<p class=\"note\">Sanitized incident report — private hostnames, addresses and credentials removed. \
Automatic redaction cannot recognise every private name. Read this report before you share it.</p>\n";
const FACTS: &str = "<dl>\n";
const FOOT: &str = "</main>\n</body>\n</html>\n";
const AI_NOTE: &str =
    "<p class=\"note\">Written by an AI model from untrusted records. Check it before you rely on it.</p>\n";
const EMPTY: &str = "<p>Nothing recorded.</p>\n";
const NO_VALUE: &str = "<dd>Not recorded</dd>\n";

/// What every export holds whatever the case is, for [`verify_sanitized_bytes`] to put aside.
const FIXED: [&str; 12] = [
    HEAD,
    AI_NOTE,
    EMPTY,
    NO_VALUE,
    NOTICE,
    LIMITATION,
    SANITIZED_EXPORT_SCHEMA,
    FOOT,
    FACTS,
    "</dl>",
    "<li>",
    "</li>",
];
const HEADINGS: [&str; 28] = [
    "<h2>Summary</h2>",
    "<h2>AI review</h2>",
    "<h2>Timeline</h2>",
    "<h2>What was removed</h2>",
    "<dt>Case</dt>",
    "<dt>State</dt>",
    "<dt>Severity</dt>",
    "<dt>Created</dt>",
    "<dt>Updated</dt>",
    "<dt>Rules</dt>",
    "<dt>Host</dt>",
    "<dt>Addresses</dt>",
    "<dt>Accounts</dt>",
    "<dt>Evidence digest</dt>",
    "<dt>Known hosts</dt>",
    "<dt>Known addresses</dt>",
    "<dt>Known accounts</dt>",
    "<dt>Site terms</dt>",
    "<dt>Other addresses</dt>",
    "<dt>Hardware addresses</dt>",
    "<dt>Private host names</dt>",
    "<dt>E-mail addresses</dt>",
    "<dt>Home folders</dt>",
    "<dt>Keys</dt>",
    "<dt>Long hex strings</dt>",
    "<dt>Links made inactive</dt>",
    "<dt>Secrets</dt>",
    "<dt>Export SHA-256</dt>",
];

/// The fixed template is the only place that may supply attributes or active content.
fn only_report_markup(page: &str) -> bool {
    let Some(body) = page.strip_prefix(HEAD).and_then(|s| s.strip_suffix(FOOT)) else { return false };
    body.split('<').skip(1).all(|tag| {
        tag.split_once('>').is_some_and(|(name, _)| {
            matches!(
                name,
                "dl" | "/dl"
                    | "dt"
                    | "/dt"
                    | "dd"
                    | "/dd"
                    | "p"
                    | "p class=\"note\""
                    | "/p"
                    | "h2"
                    | "/h2"
                    | "ul"
                    | "/ul"
                    | "li"
                    | "/li"
            )
        })
    })
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn fact(page: &mut String, heading: &str, value: &str) {
    page.push_str(heading);
    if value.is_empty() {
        page.push_str(NO_VALUE);
    } else {
        page.push_str(&format!("<dd>{}</dd>\n", escape(value)));
    }
}

fn list(page: &mut String, heading: &str, items: &[String]) {
    page.push_str(heading);
    if items.is_empty() {
        page.push_str(EMPTY);
        return;
    }
    page.push_str("<ul>\n");
    for item in items {
        page.push_str(&format!("<li>{}</li>\n", escape(item)));
    }
    page.push_str("</ul>\n");
}

/// Unix seconds as `2027-01-15T08:00:00Z`.
fn utc(seconds: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_default()
}

// --------------------------------------------------------- from the store

/// Keys of an event whose value names an account, wherever they are in it.
const ACCOUNT_KEYS: [&str; 10] =
    ["user", "username", "user_name", "srcuser", "dstuser", "src_user", "dst_user", "target_user", "account", "login"];
/// Keys of an event whose value names a machine.
const HOST_KEYS: [&str; 9] = [
    "host",
    "hostname",
    "host_name",
    "agent_name",
    "manager_name",
    "manager_name_claim",
    "collector_id",
    "server",
    "machine",
];

/// Every name the event itself marks as one.
fn marked_names(event: &Map, out: &mut Vec<(Kind, String)>) {
    for (key, value) in event {
        let kind = if ACCOUNT_KEYS.contains(&key.as_str()) {
            Some(Kind::User)
        } else if HOST_KEYS.contains(&key.as_str()) {
            Some(Kind::Host)
        } else {
            None
        };
        match value {
            Value::String(name) => {
                // The collector's own word for "no name".
                if let Some(kind) = kind.filter(|_| name != "unspecified") {
                    out.push((kind, name.clone()));
                }
            }
            Value::Object(inner) => marked_names(inner, out),
            Value::Array(items) => {
                for item in items {
                    match (item, kind) {
                        (Value::String(name), Some(kind)) => out.push((kind, name.clone())),
                        (Value::Object(inner), _) => marked_names(inner, out),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn seconds(value: Option<&Value>) -> Option<i64> {
    // Every time a store holds is far inside the range a cast keeps exact.
    sql::number(value).filter(|n| (0.0..=253_402_300_799.0).contains(n)).map(|n| n as i64)
}

/// Sanitize a stored case, read through the integrity-checked case view. `archive` must say what
/// `queue` is.
pub fn export_from_case_id(
    queue: &ReadOnlyQueue,
    archive: bool,
    case_id: &str,
    salt: &[u8; 32],
) -> Result<SanitizedIncidentExport> {
    if archive != queue.archive() {
        return Err(reject("invalid_query"));
    }
    let detail = cases::case_detail(queue, case_id, archive, None)?;
    let case = cases::bounded_get(queue as &dyn CaseSource, case_id)?;
    let event = case.event.as_object().ok_or(reject("invalid_case"))?;

    // Texts come from the case itself, not from the shortened view of it: a name cut in half
    // would be neither recognised nor gone.
    let empty = Map::new();
    let result = case.result.as_ref().and_then(Value::as_object).unwrap_or(&empty);
    let context = detail.get("context").and_then(Value::as_object).unwrap_or(&empty);
    let metadata = event.get("source_metadata").and_then(Value::as_object).unwrap_or(&empty);
    let text = |map: &Map, key: &str| map.get(key).and_then(Value::as_str).unwrap_or_default().to_owned();
    let time = |key: &str| seconds(context.get(key).or_else(|| case.archive_record.as_ref()?.get(key)));

    let mut names = Vec::new();
    marked_names(event, &mut names);
    names.sort_by(|a, b| a.1.cmp(&b.1));
    names.dedup_by(|a, b| a.1 == b.1);
    if names.len() > MAX_ITEMS {
        return Err(reject(LIMIT));
    }
    let host = [text(event, "collector_id"), text(metadata, "manager_name_claim")];
    let host_label = host.into_iter().find(|h| !h.trim().is_empty() && h != "unspecified");

    let mut rule_codes: Vec<String> = match event.get("signature_id") {
        Some(Value::String(code)) => vec![code.clone()],
        Some(Value::Number(code)) => vec![code.to_string()],
        _ => Vec::new(),
    };
    rule_codes.extend(text(event, "category").split(',').map(|c| c.trim().to_owned()).filter(|c| !c.is_empty()));

    let mut summary_lines = Vec::new();
    for (label, key) in [
        ("Detection", "signature"),
        ("Transport", "transport"),
        ("Action taken by the source", "action"),
        ("Source", "source_format"),
    ] {
        let value = text(event, key);
        if !value.is_empty() {
            summary_lines.push(format!("{label}: {value}"));
        }
    }
    for limitation in event.get("limitations").and_then(Value::as_array).into_iter().flatten() {
        summary_lines.extend(limitation.as_str().map(|l| format!("Limitation: {l}")));
    }

    let mut timeline_notes = Vec::new();
    let (created, updated) = (time("created"), time("updated"));
    for (label, at) in [
        ("Observed", seconds(event.get("observed_at"))),
        ("Case opened", created),
        ("Last updated", updated),
        ("Archived", seconds(detail.get("archived_at"))),
    ] {
        timeline_notes.extend(at.map(|at| format!("{label}: {}", utc(at))));
    }

    let verdict: Vec<String> = ["status", "reason", "summary_untrusted"]
        .into_iter()
        .map(|key| text(result, key))
        .filter(|t| !t.is_empty())
        .collect();
    let digest = text(event, "source_digest");
    let input = SanitizedExportInput {
        case_id: case_id.to_owned(),
        state: text(&detail, "state"),
        severity: text(event, "detector_severity"),
        created_utc: created,
        updated_utc: updated,
        rule_codes,
        host_label,
        source_ips: ["src_ip", "dst_ip"].map(|key| text(event, key)).into_iter().filter(|a| !a.is_empty()).collect(),
        usernames: names.iter().filter(|(kind, _)| *kind == Kind::User).map(|(_, name)| name.clone()).collect(),
        summary_lines,
        ai_verdict_summary: (!verdict.is_empty()).then(|| verdict.join("\n")),
        timeline_notes,
        evidence_digest: sql::is_hex(&digest, 64).then_some(digest),
    };
    build(&input, &names, salt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit;
    use proptest::prelude::*;
    use proptest::sample::select;

    const SALT: [u8; 32] = [7; 32];
    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn code(e: &crate::CasesError) -> &'static str {
        e.code()
    }

    fn tailnet(host: &str) -> String {
        [host, ".example", ".ts", ".net"].concat()
    }

    fn input() -> SanitizedExportInput {
        SanitizedExportInput {
            case_id: "case-0001".into(),
            state: "needs_review".into(),
            severity: "high".into(),
            created_utc: Some(1_800_000_000),
            updated_utc: Some(1_800_000_060),
            rule_codes: vec!["100200".into(), "ssh_failure".into()],
            host_label: Some("Web01.example.test".into()),
            source_ips: vec!["192.0.2.10".into(), "2001:db8::10".into()],
            usernames: vec!["alice".into()],
            summary_lines: vec!["web01: 40 failed logins for Alice from 192.0.2.10".into()],
            ai_verdict_summary: Some("ALICE@web01 from 2001:0db8:0::0010 looks like guessing".into()),
            timeline_notes: vec!["first seen from 198.51.100.7".into()],
            evidence_digest: Some(DIGEST.into()),
        }
    }

    fn json(value: serde_json::Value) -> Value {
        sql::strict_json(&value.to_string(), &sql::RESULT_LIMITS).unwrap()
    }

    fn line(text: &str) -> String {
        let one = SanitizedExportInput { summary_lines: vec![text.to_owned()], ..input() };
        let export = sanitize_incident(&one, &SALT).unwrap_or_else(|e| panic!("{text}: {e}"));
        export.document().summary_lines.join("\n")
    }

    #[test]
    fn known_names_get_one_pseudonym_everywhere() {
        let export = sanitize_incident(&input(), &SALT).unwrap();
        let d = export.document();
        let host = d.host_label.clone().unwrap();
        assert!(host.starts_with("host-") && host.len() == 13, "{host}");
        assert!(d.source_ips.iter().all(|ip| ip.starts_with("ip-") && ip.len() == 11));
        assert_eq!(
            d.summary_lines,
            [format!("{host}: 40 failed logins for {} from {}", d.usernames[0], d.source_ips[0])]
        );
        assert_eq!(
            d.ai_verdict_summary.clone().unwrap(),
            // `user@host` is an address of its own kind.
            format!("[REDACTED-EMAIL] from {} looks like guessing", d.source_ips[1])
        );
        assert_eq!(d.timeline_notes, ["first seen from [REDACTED-IP]"]);
        assert_eq!((d.case_id.as_str(), d.evidence_digest.as_deref()), ("case-0001", Some(DIGEST)));
        assert_eq!(d.rule_codes, ["100200", "ssh_failure"]);
    }

    #[test]
    fn the_salt_decides_the_pseudonyms() {
        let label = |salt| sanitize_incident(&input(), salt).unwrap().document().host_label.clone();
        assert_eq!(label(&SALT), label(&SALT));
        assert_ne!(label(&SALT), label(&[8; 32]));
        assert_eq!(code(&sanitize_incident(&input(), &[0; 32]).unwrap_err()), "sanitized_export_salt");
        // SHA-256(salt || tag || name), and the tag keeps a host and an account apart.
        let mut hash = Sha256::new();
        hash.update(SALT);
        hash.update(b"hostweb01.example.test");
        assert_eq!(label(&SALT).unwrap(), format!("host-{}", &hex::encode(hash.finalize())[..8]));
        assert_ne!(pseudonym(&SALT, Kind::Host, "x")[5..], pseudonym(&SALT, Kind::User, "x")[5..]);
    }

    #[test]
    fn patterns_are_removed_from_every_text() {
        for (given, wanted) in [
            ("from 198.51.100.7 to 203.0.113.0/24.", "from [REDACTED-IP] to [REDACTED-IP]."),
            ("x198.51.100.7y and 198[.]51[.]100[.]7", "x[REDACTED-IP]y and [REDACTED-IP]"),
            (
                "a 2001:db8::1 b [2001:db8::2]:443 c 2001:db8::/32",
                "a [REDACTED-IP] b [[REDACTED-IP]]:443 c [REDACTED-IP]",
            ),
            ("mapped ::ffff:198.51.100.7, zone 2001:db8::3%eth0", "mapped [REDACTED-IP], zone [REDACTED-IP]"),
            ("card aa:bb:cc:00:11:22 and AA-BB-CC-00-11-22", "card [REDACTED-MAC] and [REDACTED-MAC]"),
            ("ask bob@example.test.", "ask [REDACTED-EMAIL]"),
            (
                "nas.local, pbx.lan, a.b.home.arpa, db.internal, ad.corp",
                "[REDACTED-HOST], [REDACTED-HOST], [REDACTED-HOST], [REDACTED-HOST], [REDACTED-HOST]",
            ),
            ("Authorization: Bearer abc.def", "Authorization: [REDACTED-SECRET]"),
            ("db_password=hunter2 x", "db_password=[REDACTED-SECRET] x"),
            ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA bob@pc done", "[REDACTED-KEY] done"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY----- rest", "[REDACTED-KEY] rest"),
            ("BEGIN PRIVATE KEY cut off", "[REDACTED-KEY]"),
            ("sum 0123456789abcdef0123456789abcdef01234567.", "sum [REDACTED-HEX]."),
            ("short 0123456789abcdef stays", "short 0123456789abcdef stays"),
            ("get http://example.test/a", "get hxxp://example.test/a"),
            ("ftp://name:word@example.test/", "ftp://[REDACTED-SECRET]@example.test/"),
            ("/home/example/.ssh", "/home/[REDACTED-USER]/.ssh"),
            ("at 12:34:56 in std::fmt, version 1.2.3", "at 12:34:56 in std::fmt, version 1.2.3"),
            ("split 198.51.\u{200b}100.7", "split [REDACTED-IP]"),
        ] {
            assert_eq!(line(given), wanted, "{given}");
        }
        assert_eq!(line(&format!("see {}.", tailnet("pc"))), "see [REDACTED-HOST]");
    }

    #[test]
    fn names_are_matched_whole() {
        let given = SanitizedExportInput { usernames: vec!["al".into(), "bob".into()], ..input() };
        let given = SanitizedExportInput { summary_lines: vec!["al met BOB, also bobby".into()], ..given };
        let export = sanitize_incident(&given, &SALT).unwrap();
        let d = export.document();
        assert_eq!(d.summary_lines, [format!("{} met {}, also bobby", d.usernames[0], d.usernames[1])]);
    }

    /// Adversarial probe: each of these, put back into a finished report, must stop it.
    #[test]
    fn a_survivor_refuses_the_report() {
        let export = sanitize_incident(&input(), &SALT).unwrap();
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        let json = String::from_utf8(export.to_json_bytes().unwrap()).unwrap();
        let html = export.to_standalone_html().unwrap();
        for clean in [&json, &html] {
            verify_sanitized_bytes(clean.as_bytes(), &guard).unwrap();
        }
        for leak in [
            "web01.example.test",
            "WEB01",
            "alice",
            "(Alice)",
            "192.0.2.10",
            "2001:db8::10",
            "198.51.100.7",
            "2001:DB8:0:0:0:0:0:9",
            "aa:bb:cc:00:11:22",
            "Bearer abc",
            "-----BEGIN RSA PRIVATE KEY-----",
            "nas.local",
            &tailnet("pc"),
        ] {
            for clean in [&json, &html] {
                let dirty = clean.replace("[REDACTED-IP]", leak);
                assert_ne!(&dirty, clean);
                assert_eq!(code(&verify_sanitized_bytes(dirty.as_bytes(), &guard).unwrap_err()), LEAK, "{leak}");
            }
        }
        assert_eq!(code(&verify_sanitized_bytes(&[0xff], &guard).unwrap_err()), LEAK);
    }

    /// The JSON and the page of [`input`], with `leak` put where a marker was.
    fn refused(leak: &str, guard: &LeakGuard) -> [bool; 2] {
        let export = sanitize_incident(&input(), &SALT).unwrap();
        let json = String::from_utf8(export.to_json_bytes().unwrap()).unwrap();
        [json, export.to_standalone_html().unwrap()].map(|clean| {
            verify_sanitized_bytes(clean.as_bytes(), guard).unwrap();
            let dirty = clean.replace("[REDACTED-IP]", leak);
            assert_ne!(dirty, clean);
            verify_sanitized_bytes(dirty.as_bytes(), guard).is_err_and(|e| e.code() == LEAK)
        })
    }

    /// In JSON a line break is `\n`: a letter right before the name.
    #[test]
    fn an_escape_hides_no_survivor() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        for name in ["alice", "Web01", "web01.example.test"] {
            for before in ["\\n", "\\t", "\\r", "\\b", "\\f", "\\u0009", "\\u000a", "\\u003e", "\\\\\\n", "\\\\n"] {
                assert_eq!(refused(&format!("x{before}{name}"), &guard), [true; 2], "{before}{name}");
            }
            // A longer word is another name.
            assert_eq!(refused(&format!("xn{name}"), &guard), [false; 2], "{name}");
            assert_eq!(refused(&format!("x\\u0061{name}"), &guard), [false; 2], "{name}");
        }
        // As the serializer really writes it.
        let mut export = sanitize_incident(&input(), &SALT).unwrap();
        for text in ["one\nalice", "one\talice", "one\nWeb01"] {
            export.document.summary_lines = vec![text.to_owned()];
            assert_eq!(code(&export.to_json_bytes().unwrap_err()), LEAK, "{text}");
            assert_eq!(code(&export.to_standalone_html().unwrap_err()), LEAK, "{text}");
        }
        // A log that was quoted before it came here is cleaned, not refused.
        let given = SanitizedExportInput {
            summary_lines: vec![r"a\nalice\tweb01 \u003calice\u003e b\\nalice from\n2001:db8::10".into()],
            ..input()
        };
        let export = sanitize_incident(&given, &SALT).unwrap();
        let d = export.document();
        let (host, user, ip) = (d.host_label.as_ref().unwrap(), &d.usernames[0], &d.source_ips[1]);
        assert_eq!(d.summary_lines, [format!(r"a\n{user}\t{host} \u003c{user}\u003e b\\n{user} from\n{ip}")]);
    }

    #[test]
    fn a_credential_that_survives_refuses_the_report() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        for leak in [
            "Bearer\tabc",
            "Bearer\nabc",
            "x Bearer\\tabc",
            "bearer\\nabc",
            "bearer\\u0020abc",
            "\\nBearer abc",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA",
            "ssh-rsa\\tAAAAC3NzaC1lZDI1NTE5AAAA",
            "bob@elsewhere.test",
            "\\nbob@elsewhere.test",
            "ftp://name:word@elsewhere.test/",
            // No e-mail address reads like this one.
            "ftp://name:word!@elsewhere.test/",
            "eyJhbGciOiJIUzI1NiJ9.e30.abc",
        ] {
            assert_eq!(refused(leak, &guard), [true; 2], "{leak:?}");
        }
        for (given, wanted) in [
            ("a Bearer\tabc b", "a [REDACTED-SECRET] b"),
            ("a Bearer\nabc b", "a [REDACTED-SECRET] b"),
            ("a Bearer \t\n abc b", "a [REDACTED-SECRET] b"),
            (r"a Bearer\tabc b", "a [REDACTED-SECRET] b"),
            (r"a\nBearer\\nabc b", r"a\n[REDACTED-SECRET] b"),
            (r"a Bearer abc b", "a [REDACTED-SECRET] b"),
            ("WWW-Authenticate: Bearer", "WWW-Authenticate: [REDACTED-SECRET]"),
            (r"ssh-ed25519\tAAAAC3NzaC1lZDI1NTE5AAAA b", "[REDACTED-KEY] b"),
        ] {
            assert_eq!(line(given), wanted, "{given}");
        }
        // What only looks like a letter before `@` or a dot is a line break.
        for clean in ["a\n@b", "a\n.local/share", "see http://a.test\n@b"] {
            line(clean);
        }
    }

    #[test]
    fn an_address_is_guarded_without_its_zone_or_prefix() {
        let given = SanitizedExportInput {
            source_ips: vec!["FE80::1%eth0".into(), "192.0.2.10/24".into(), "[2001:DB8:0::7]".into()],
            ..input()
        };
        let guard = LeakGuard::new(&given, &SALT).unwrap();
        for address in ["fe80::1%eth0", "fe80::1", "192.0.2.10/24", "192.0.2.10", "2001:db8::7"] {
            assert!(guard.addresses.iter().any(|a| a == address), "{address}");
            let rendered = format!("a {address} b");
            assert_eq!(code(&verify_sanitized_bytes(rendered.as_bytes(), &guard).unwrap_err()), LEAK, "{address}");
        }
    }

    #[test]
    fn a_label_before_an_address_takes_none_of_it() {
        let whole = "2001:0db8:85a3:0000:0000:8a2e:0370:7334";
        for (given, wanted) in [
            (format!("src:{whole}"), "src:[REDACTED-IP]"),
            (format!("eth0:{whole} up"), "eth0:[REDACTED-IP] up"),
            // Not even where the label is a group by itself.
            (format!("add:{whole}"), "[REDACTED-IP]"),
            // A letter before it does not save it.
            (format!("x{whole}y"), "x[REDACTED-IP]y"),
            ("xfe80::1y".to_owned(), "x[REDACTED-IP]y"),
            ("xfd12:3456::1 and wlan0:fe80::5".to_owned(), "x[REDACTED-IP] and wlan0:[REDACTED-IP]"),
            ("std::fmt at 12:34:56, feed: ffd: ok".to_owned(), "std::fmt at 12:34:56, feed: ffd: ok"),
        ] {
            assert_eq!(line(&given), wanted, "{given}");
        }
        let given = SanitizedExportInput {
            source_ips: vec!["fe80::1".into(), "fd00::10".into(), whole.into()],
            summary_lines: vec![format!("src:fe80::1 eth0:fd00::10 dst:{whole}")],
            ..input()
        };
        let export = sanitize_incident(&given, &SALT).unwrap();
        let d = export.document();
        let [link, local, global] = d.source_ips.as_slice() else { panic!() };
        assert_eq!(d.summary_lines, [format!("src:{link} eth0:{local} dst:{global}")]);

        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        for leak in ["xfe80::1y", "xFD00::1y", "x::ffff:1y", &format!("src:{whole}"), &format!("x{whole}y")] {
            assert_eq!(refused(leak, &guard), [true; 2], "{leak}");
        }
    }

    #[test]
    fn quoted_secrets_are_removed() {
        for (given, wanted) in [
            (r#"{\"api_key\":\"abc def\",\"n\":1}"#, r#"{\"api_key\":[REDACTED-SECRET],\"n\":1}"#),
            (r#"{\"password\": \"a\\\"b c\", \"n\":1}"#, r#"{\"password\": [REDACTED-SECRET], \"n\":1}"#),
            (r#"{\\\"token\\\":\\\"abc def\\\",\\\"n\\\":1}"#, r#"{\\\"token\\\":[REDACTED-SECRET],\\\"n\\\":1}"#),
            (r#"{"secret":"a\"b c","n":1}"#, r#"{"secret":[REDACTED-SECRET],"n":1}"#),
            (r#"password="cut off"#, "password=[REDACTED-SECRET] off"),
            (r#"{\"password\":\"cut"#, r#"{\"password\":[REDACTED-SECRET]"#),
        ] {
            assert_eq!(line(given), wanted, "{given}");
        }
    }

    #[test]
    fn a_home_folder_is_removed_unless_it_has_a_pseudonym() {
        let home = |name: &str| ["/home/", name, "/x"].concat();
        for name in ["user-admin", "user-1234567", "user-123456789", "user-deadbeef", "user-"] {
            assert_eq!(line(&home(name)), "/home/[REDACTED-USER]/x", "{name}");
        }
        let given = SanitizedExportInput { summary_lines: vec![home("alice")], ..input() };
        let export = sanitize_incident(&given, &SALT).unwrap();
        let d = export.document();
        assert_eq!(d.summary_lines, [home(&d.usernames[0])]);
    }

    #[test]
    fn a_name_is_the_same_in_every_case() {
        let given = SanitizedExportInput {
            host_label: Some("Build".into()),
            usernames: vec!["build".into(), "BUILD".into(), "Alice".into(), "aLICE".into()],
            summary_lines: vec!["build BUILD alice".into()],
            ..input()
        };
        let export = sanitize_incident(&given, &SALT).unwrap();
        let d = export.document();
        let host = d.host_label.as_ref().unwrap();
        // The first of two meanings, in the fields as in the text.
        let [first, alice] = d.usernames.as_slice() else { panic!("{:?}", d.usernames) };
        assert_eq!(first, host);
        assert_eq!(d.summary_lines, [format!("{host} {host} {alice}")]);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        /// What the check refuses, the scrubber removes: a log cannot keep its own case from being
        /// exported.
        #[test]
        fn a_log_can_always_be_exported(parts in proptest::collection::vec((select(WORDS), select(BETWEEN)), 0..6)) {
            let text: String = parts.into_iter().flat_map(|(word, between)| [word, between]).collect();
            let given = SanitizedExportInput { summary_lines: vec![text.clone()], ..input() };
            prop_assert!(sanitize_incident(&given, &SALT).is_ok(), "{text:?}");
        }
    }
    const WORDS: &[&str] = &[
        "alice",
        "Web01",
        "web01.example.test",
        "192.0.2.10",
        "198.51.100.7",
        "2001:db8::10",
        "src:fd00::1",
        "::ffff:1",
        "fd12:",
        "Bearer",
        "token=",
        "eyJhbGciOiJIUzI",
        "AAAAC3NzaC1lZDI1NTE5AAAA",
        "bob@a.test",
        "@b",
        "http://a.test",
        "nas.local",
        ".local",
        "x",
        "--token",
        "-u",
        "a:b",
        "mysql",
        "-p",
    ];
    const BETWEEN: &[&str] = &[
        " ", "\n", "\t", "\\n", "\\t", "\\b", "\\\\n", "\\u0020", "\\u003c", "\\", "\"", "\\\"", "'", "/", ",", "<",
        "&",
    ];

    #[test]
    fn encoded_text_is_scrubbed_and_the_rendered_guard_is_independent() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        for (raw, expected) in [
            ("bob%40example.test", "[REDACTED-EMAIL]"),
            ("bob&#64;example&period;test", "[REDACTED-EMAIL]"),
            (r"bob\u0040example.test", "[REDACTED-EMAIL]"),
            (r"bob\\u0040example.test", "[REDACTED-EMAIL]"),
            ("bob%2540example.test", "[REDACTED-EMAIL]"),
            ("bob&amp;commat;example.test", "[REDACTED-EMAIL]"),
            ("ftp://sample%3Afixture%40example.test", "[REDACTED-SECRET]"),
            ("api_key&#x3d;&quot;example phrase&quot;", "[REDACTED-SECRET]"),
            ("t&#111;ken&equals;fixture", "[REDACTED-SECRET]"),
            (r"\u0074oken\u003Afixture", "[REDACTED-SECRET]"),
            ("password=fixture%20tail", "[REDACTED-SECRET]"),
            ("password=fixture&semi;tail", "[REDACTED-SECRET]"),
            ("token%253Dfixture", "[REDACTED-SECRET]"),
            ("Bearer&#32;fixture", "[REDACTED-SECRET]"),
            ("198&#46;51%2e100.7", "[REDACTED-IP]"),
            ("AA-BB-CC-00-11-22", "[REDACTED-MAC]"),
            ("aabb.cc00.1122", "[REDACTED-MAC]"),
            ("aa%2Dbb%2Dcc%2D00%2D11%2D22", "[REDACTED-MAC]"),
            ("fe80::1%eth0", "[REDACTED-IP]"),
            ("fe80::1%31zone", "[REDACTED-IP]"),
            ("fe80::1%25%65%74%68%30/64", "[REDACTED-IP]"),
            ("fe80::aa:bb:cc:00:11:22%eth0", "[REDACTED-IP]"),
            ("fe80::1%25eth0/64", "[REDACTED-IP]"),
            ("::ffff:198.51.100.7", "[REDACTED-IP]"),
        ] {
            assert_eq!(line(raw), expected, "{raw}");
            assert_eq!(refused(raw, &guard), [true; 2], "{raw}");
        }
        for raw in ["password=fixture", "token=@fixture", "token: fixture", "secret='fixture'", "api_key: \"fixture\""]
        {
            assert_eq!(refused(raw, &guard), [true; 2], "{raw}");
        }
        let literal = "same text at 12:34:56 on 2027-01-15T08:00:00Z, 100% complete, 100200 ssh_failure";
        assert_eq!(line(literal), literal);
        assert_eq!(line("at 12:34:56%20ok"), "at 12:34:56 ok");
    }

    #[test]
    fn encoded_names_and_mapped_addresses_keep_the_same_pseudonyms() {
        let given = SanitizedExportInput {
            host_label: Some("W%65b01.example.test".into()),
            source_ips: vec!["192.0.2.10".into(), "::ffff:192.0.2.10".into()],
            usernames: vec![r"al\u0069ce".into(), "café".into()],
            summary_lines: vec![r"Web01 %61lice caf%C3%A9 192.0.2.10 [::ffff:c000:20a]".into()],
            ..input()
        };
        let export = sanitize_incident(&given, &SALT).unwrap();
        let d = export.document();
        let [ip] = d.source_ips.as_slice() else { panic!() };
        let [user, other] = d.usernames.as_slice() else { panic!() };
        let host = d.host_label.as_ref().unwrap();
        assert_eq!(d.summary_lines, [format!("{host} {user} {other} {ip} [{ip}]")]);
        let guard = LeakGuard::new(&given, &SALT).unwrap();
        for leak in ["a%6cice", "web&#48;1", r"ca\u0066é"] {
            assert_eq!(refused(leak, &guard), [true; 2]);
        }
        // An encoding beyond the budget must not be passed through in either format.
        assert_eq!(line("bob%25252540example.test"), "[REDACTED-EMAIL]");
        let deep = "bob%252525252540example.test";
        assert_eq!(line(deep), "[REDACTED-SECRET]");
        assert_eq!(refused(deep, &guard), [true; 2]);
        let short =
            SanitizedExportInput { usernames: vec!["u".into()], summary_lines: vec!["u user %75".into()], ..input() };
        let short = sanitize_incident(&short, &SALT).unwrap();
        let name = &short.document().usernames[0];
        assert_eq!(short.document().summary_lines, [format!("{name} user {name}")]);
    }

    #[test]
    fn short_encoded_pairs_and_padded_tokens_are_removed_whole() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        for value in [
            "dTpw",
            "dXNlcjpkZW1v",
            "c2FtcGxlOmZpeHR1cmU=",
            "c2FtcGxlOmZpeHR1cmU",
            "Zml4dHVyZT1hbHBoYQ==",
            "c2FtcGxlOng-Pw==",
            "bmFtZTrimIM=",
            "eyJ0ZXN0IjoxfQ==.e30=.fixture===",
            "eyJhIjoxfQ=.e30==.a_b-c",
        ] {
            assert_eq!(line(&format!("left {value} right")), "left [REDACTED-SECRET] right", "{value}");
            assert_eq!(refused(value, &guard), [true; 2], "{value}");
        }
        for keep in ["normal text", "42 requests received", "basic validation", "digest verified", "ZXhhbXBsZQ=="] {
            assert_eq!(line(keep), keep);
        }
    }

    #[test]
    fn pem_blocks_can_span_lines_and_list_items() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        for label in ["RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PUBLIC KEY", "CERTIFICATE", "ENCRYPTED PRIVATE KEY"] {
            let begin = format!("-----BEGIN {label}-----");
            let end = format!("-----END {label}-----");
            let given = SanitizedExportInput {
                summary_lines: vec![
                    format!("before {begin}"),
                    "fixture-a".into(),
                    "fixture-b".into(),
                    format!("{end} after"),
                ],
                timeline_notes: vec!["kept".into()],
                ..input()
            };
            let export = sanitize_incident(&given, &SALT).unwrap();
            assert_eq!(export.document().summary_lines, ["before [REDACTED-KEY]", " after"]);
            assert_eq!(export.document().timeline_notes, ["kept"]);
            assert_eq!(export.document().redaction_counts.get("keys"), Some(&1));
            for output in
                [String::from_utf8(export.to_json_bytes().unwrap()).unwrap(), export.to_standalone_html().unwrap()]
            {
                assert!(!output.contains("fixture-") && !output.contains("-----"));
            }
            assert_eq!(refused(&begin, &guard), [true; 2]);
        }
        assert_eq!(
            line("-----BEGIN OPENSSH\nPRIVATE KEY-----\nfixture\n-----END OPENSSH PRIVATE KEY----- ok"),
            "[REDACTED-KEY] ok"
        );
        let given = SanitizedExportInput {
            summary_lines: vec!["-----BEGIN".into(), "PRIVATE KEY-----".into(), "fixture-a".into()],
            ai_verdict_summary: Some("fixture-b".into()),
            timeline_notes: vec!["fixture-c".into()],
            ..input()
        };
        let report = sanitize_incident(&given, &SALT).unwrap();
        assert_eq!(report.document().summary_lines, ["[REDACTED-KEY]"]);
        assert_eq!(
            line(r"-----BEGIN OPENSSH\nPRIVATE KEY----- fixture -----END OPENSSH PRIVATE KEY----- ok"),
            "[REDACTED-KEY] ok"
        );
        let mut mixed = given.clone();
        mixed.summary_lines = vec![format!("token%3Dfixture -----{}-----", "BEGIN PRIVATE KEY"), "fixture-more".into()];
        let mixed = sanitize_incident(&mixed, &SALT).unwrap();
        assert!(!mixed.to_standalone_html().unwrap().contains("fixture-"));
        assert!(!report.to_standalone_html().unwrap().contains("fixture-"));
        assert!(!String::from_utf8(report.to_json_bytes().unwrap()).unwrap().contains("fixture-"));
    }

    #[test]
    fn html_guard_accepts_only_the_static_template_and_inert_tags() {
        let export = sanitize_incident(&input(), &SALT).unwrap();
        let clean = export.to_standalone_html().unwrap();
        for tag in ["<script>", "<img>", "<li class=\"unexpected\">", "<a>", "<style>", "</main>"] {
            let changed = clean.replace("[REDACTED-IP]", tag);
            assert_eq!(code(&verify_sanitized_bytes(changed.as_bytes(), &export.guard).unwrap_err()), LEAK);
        }
        let changed = clean.replace("default-src 'none'", "default-src *");
        assert_eq!(code(&verify_sanitized_bytes(changed.as_bytes(), &export.guard).unwrap_err()), LEAK);
        let text = "&#60;strong&#62;quoted&#60;/strong&#62;";
        let given = SanitizedExportInput {
            rule_codes: vec![text.into()],
            summary_lines: vec![text.into()],
            timeline_notes: vec![text.into()],
            ai_verdict_summary: Some(text.into()),
            ..input()
        };
        let html = sanitize_incident(&given, &SALT).unwrap().to_standalone_html().unwrap();
        assert_eq!(html.matches("&lt;strong&gt;quoted&lt;/strong&gt;").count(), 4);
        assert!(!html.contains("<strong>"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn mixed_transport_encodings_never_publish_the_value(
            forms in proptest::collection::vec(0u8..5, "token=SampleOnly".len()),
        ) {
            let encoded: String = "token=SampleOnly".bytes().zip(forms).map(|(b, f)| match f {
                0 => char::from(b).to_string(),
                1 => format!("%{b:02X}"),
                2 => format!("&#{b};"),
                3 => format!("&#x{b:x};"),
                _ => format!(r"\u{b:04x}"),
            }).collect();
            let given = SanitizedExportInput {
                rule_codes: vec![encoded.clone()],
                summary_lines: vec![encoded.clone()],
                ai_verdict_summary: Some(encoded.clone()),
                timeline_notes: vec![encoded.clone()],
                ..input()
            };
            let export = sanitize_incident(&given, &SALT).unwrap();
            let json = String::from_utf8(export.to_json_bytes().unwrap()).unwrap();
            for rendered in [json, export.to_standalone_html().unwrap()] {
                prop_assert_eq!(rendered.matches("[REDACTED-SECRET]").count(), 4);
                prop_assert!(!rendered.contains(&encoded) && !rendered.contains("SampleOnly"));
            }
            prop_assert_eq!(refused(&encoded, &export.guard), [true; 2]);
        }
    }

    #[test]
    fn direct_verification_enforces_export_bounds() {
        let too_many = SanitizedExportInput { usernames: vec!["fixture".into(); MAX_ITEMS + 1], ..input() };
        assert_eq!(LeakGuard::new(&too_many, &SALT).unwrap_err().code(), LIMIT);
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        let giant = vec![0xff; 16 * MAX_TEXT_BYTES + 1];
        assert_eq!(verify_sanitized_bytes(&giant, &guard).unwrap_err().code(), LIMIT);
    }

    #[test]
    fn non_address_ipv6_prefixes_do_not_bypass_percent_decoding() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        for raw in [
            "::%74%6f%6b%65%6e%3d%53%65%63%72%65%74",
            "foo::%61%6c%69%63%65",
            "::%62%6f%62%40%65%78%61%6d%70%6c%65%2e%74%65%73%74",
            "g0::1%74%6f%6b%65%6e%3d%53%65%63%72%65%74",
            "&#120;0::1%74%6f%6b%65%6e%3d%53%65%63%72%65%74",
        ] {
            let scrubbed = line(raw);
            assert!(
                !scrubbed.contains("Secret") && !scrubbed.contains("alice") && !scrubbed.contains("bob@"),
                "{raw} -> {scrubbed}"
            );
            assert!(
                !scrubbed.contains("%74") && !scrubbed.contains("%61") && !scrubbed.contains("%62"),
                "{raw} -> {scrubbed}"
            );
            assert_eq!(refused(raw, &guard), [true; 2], "{raw}");
        }
        // Legitimate scoped IPv6 addresses still redact whole without breaking scope handling.
        assert_eq!(line("fe80::1%31zone"), "[REDACTED-IP]");
        assert_eq!(line("src:2001:db8::1%31zone"), "src:[REDACTED-IP]");
    }

    #[test]
    fn lowercase_incident_prose_is_not_truncated_as_pem() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        let given = SanitizedExportInput {
            summary_lines: vec![
                "begin certificate check before rollover".into(),
                "Will begin public key rotation tonight".into(),
                "begin the TLS client certificate check".into(),
                "Begin certificate check completed".into(),
            ],
            ai_verdict_summary: Some("verdict survives prose".into()),
            timeline_notes: vec!["timeline note survives prose".into()],
            ..input()
        };
        let export = sanitize_incident(&given, &SALT).unwrap();
        assert_eq!(export.document().summary_lines, given.summary_lines);
        assert_eq!(export.document().ai_verdict_summary.as_deref(), Some("verdict survives prose"));
        assert_eq!(export.document().timeline_notes, ["timeline note survives prose"]);
        assert_eq!(export.document().redaction_counts.get("keys"), None);
        assert_eq!(refused("begin certificate check", &guard), [false; 2]);
        // Armored lowercase PEM blocks are still removed and refused.
        assert_eq!(
            line("-----begin private key-----\nfixture\n-----end private key----- ok"),
            "[REDACTED-KEY] ok"
        );
        assert_eq!(refused("-----begin private key-----", &guard), [true; 2]);
        assert_eq!(line("BEGIN PRIVATE KEY cut off"), "[REDACTED-KEY]");
    }

    #[test]
    fn assignment_guard_catches_newline_and_bracketed_values_without_tripping_on_markers() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        for raw in [
            "password=\nleaked",
            "password=\r\nleaked",
            "password=(leaked)",
            "token={leaked}",
            "password=[leaked]",
            "password=^leaked",
            "password=|leaked",
            "password=`leaked`",
            "password=[REDACTED-SECRET]leaked",
        ] {
            assert_eq!(refused(raw, &guard), [true; 2], "{raw}");
        }
        // Scrubbed exports with trailing prose or newlines after markers stay accepted.
        let given = SanitizedExportInput {
            summary_lines: vec![
                "password=fixture tail".into(),
                "password=\nfixture".into(),
                "token={fixture}".into(),
                "password=[fixture]".into(),
            ],
            ..input()
        };
        let export = sanitize_incident(&given, &SALT).unwrap();
        assert_eq!(export.document().summary_lines[0], "password=[REDACTED-SECRET] tail");
        assert_eq!(export.document().summary_lines[1], "password=\n[REDACTED-SECRET]");
        assert_eq!(export.document().summary_lines[2], "token=[REDACTED-SECRET]");
        assert_eq!(export.document().summary_lines[3], "password=[REDACTED-SECRET]");
    }

    #[test]
    fn round2_pem_ipv6_json_key_and_marker_suffix_regressions() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();

        // High #1: Escaped-newline and underscore-prefixed unarmored uppercase PEM blocks.
        for raw in [
            r"log\\nBEGIN PRIVATE KEY\nsecret-line\nEND PRIVATE KEY",
            "pem_BEGIN PRIVATE KEY\nsecret-line",
            r"log\nBEGIN PRIVATE KEY\nsecret-line",
        ] {
            let given = SanitizedExportInput { summary_lines: vec![raw.into()], ..input() };
            let export = sanitize_incident(&given, &SALT).unwrap();
            let json = String::from_utf8(export.to_json_bytes().unwrap()).unwrap();
            let html = export.to_standalone_html().unwrap();
            for rendered in [&json, &html] {
                assert!(!rendered.contains("secret-line"), "{raw} -> {rendered}");
                assert!(rendered.contains("[REDACTED-KEY]"), "{raw} -> {rendered}");
            }
            assert_eq!(refused(raw, &guard), [true; 2], "{raw}");
        }

        // High #2: IPv6 spliced before web_token/base64_word prevents scope/hextet splits.
        for raw in [
            "fe80::1%eyJ00%2f%68%6f%6d%65%2f%76%69%63%74%69%6d",
            "fe80::1%dTpw%41%62%31%63%32%44%33%65%34%46%35%67%36%48%37%69%38%4a%39%6b%30%4c%31%6d%32%4e%33%6f%34%50%35%71%36%52%37%73%38%54%39%75",
            "fe80::1%eyJ00%68%74%74%70%3a%2f%2f%65%76%69%6c%2e%74%65%73%74",
            "fe80::1%eyJ00%61%6c%69%63%65",
            "fe80::1%dTpw%74%6f%6b%65%6e%3d%53%65%63%72%65%74",
            "2001:db8:1:2:3:4:aD1A:5",
            "2001:db8:1:2:3:4:aD1A:5%2f%68%6f%6d%65%2f%76%69%63%74%69%6d",
        ] {
            assert_eq!(line(raw), "[REDACTED-IP]", "{raw}");
            assert_eq!(refused(raw, &guard), [true; 2], "{raw}");
        }
        // Known global IPv6 with a base64-looking hextet (`aD1A`) keeps its pseudonym.
        let known_v6 = SanitizedExportInput {
            source_ips: vec!["2001:db8:1:2:3:4:aD1A:5".into()],
            summary_lines: vec!["peer 2001:db8:1:2:3:4:aD1A:5 connected".into()],
            ..input()
        };
        let v6_export = sanitize_incident(&known_v6, &SALT).unwrap();
        let ip = &v6_export.document().source_ips[0];
        assert_eq!(v6_export.document().summary_lines, [format!("peer {ip} connected")]);

        // Medium #3: O(N + M) normalize() handles thousands of IPv6 + percent tokens promptly.
        let many = format!("{}{}", "a::1 ".repeat(4_000), "%20 ".repeat(4_000));
        let normalized = normalize(&many, rules().unwrap()).unwrap();
        assert!(normalized.starts_with("a::1 ") && normalized.ends_with("  "));

        // Medium #4: `"a"::1%74...` is refused in HTML, raw text, and JSON-shaped bytes.
        let tricky = r#""a"::1%74%6f%6b%65%6e%3d%53%65%63%72%65%74"#;
        assert_eq!(refused(tricky, &guard), [true; 2]);
        assert_eq!(code(&verify_sanitized_bytes(tricky.as_bytes(), &guard).unwrap_err()), LEAK);
        let tricky_json = format!("{{{tricky}}}");
        assert_eq!(code(&verify_sanitized_bytes(tricky_json.as_bytes(), &guard).unwrap_err()), LEAK);

        // Low #5: Non-alphanumeric forged suffixes after markers are refused, and glued
        // quoted secrets (`token="x"x `, `password="part1"_part2`) scrub and export cleanly.
        for forged in [
            "password=[REDACTED-SECRET]_leaked",
            "password=[REDACTED-SECRET]-leaked",
            "password=[REDACTED-SECRET]$secret",
            "password=[REDACTED-SECRET]!secret",
            "password=[REDACTED-SECRET](leaked)",
            "password=[REDACTED-SECRET][leaked]",
            "password=[REDACTED-SECRET]{leaked}",
            "password=[REDACTED-SECRET].leaked",
        ] {
            assert_eq!(refused(forged, &guard), [true; 2], "{forged}");
        }
        assert_eq!(line("token=\"x\"x "), "token=[REDACTED-SECRET] ");
        assert_eq!(line("password=\"part1\"_part2"), "password=[REDACTED-SECRET]");
        assert_eq!(line("{\"secret\":\"a\\\"b c\"}"), "{\"secret\":[REDACTED-SECRET]}");
        assert_eq!(line("(token=\"abc\")"), "(token=[REDACTED-SECRET])");
    }

    #[test]
    fn round3_ipv6_adjacent_credentials_and_closed_json_key_allowlist() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();

        // High #1: Compressed IPv6, ipv6_left prefixes, and +/= scoped credentials never leak.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.WyJhZG1pbiIsInNlY3JldCJd.sig123456";
        let known_jwt = SanitizedExportInput {
            source_ips: vec!["2001:db8::10".into()],
            summary_lines: vec![
                format!("2001:db8::10:{jwt}"),
                "2001:db8::10:c2FtcGxlOmZpeHR1cmU=".into(),
            ],
            ..input()
        };
        let export = sanitize_incident(&known_jwt, &SALT).unwrap();
        let ip = &export.document().source_ips[0];
        assert_eq!(
            export.document().summary_lines,
            [format!("{ip}:[REDACTED-SECRET]"), format!("{ip}:[REDACTED-SECRET]")]
        );
        for (raw, expected) in [
            (
                "2001:db8::10:eyJhbGciOiJIUzI1NiJ9.e30.abc",
                "[REDACTED-IP]:[REDACTED-SECRET]",
            ),
            ("fe80::1:eyJ1c2VyIjoiYWxpY2UifQ==", "[REDACTED-IP]:[REDACTED-SECRET]"),
            ("fe80::1:dXNlcjpkZW1v", "[REDACTED-IP]:[REDACTED-SECRET]"),
            ("fd00:eyJhbGciOiJIUzI1NiJ9.e30.abc", "[REDACTED-IP][REDACTED-SECRET]"),
            ("fe80:dXNlcjpzZWNyZXQ=", "[REDACTED-IP][REDACTED-SECRET]"),
            ("::ffff:c2FtcGxlOmZpeHR1cmU=", "[REDACTED-IP][REDACTED-SECRET]"),
            ("fe80::1%dTp+bXlzZWNyZXQ=", "[REDACTED-IP]%[REDACTED-SECRET]"),
            ("fe80::1%eyJ0ZXN0IjoxfQ==.e30=.mysecret", "[REDACTED-IP]%[REDACTED-SECRET]"),
            (
                "fe80::1%eyJ0ZXN0IjoxfQ==%2f%68%6f%6d%65%2f%76%69%63%74%69%6d",
                "[REDACTED-IP]%[REDACTED-SECRET]/home/[REDACTED-USER]",
            ),
        ] {
            let got = line(raw);
            if raw.starts_with("2001:db8::10:") {
                assert!(got.ends_with(":[REDACTED-SECRET]"), "{raw} -> {got}");
            } else {
                assert_eq!(got, expected, "{raw}");
            }
        }

        // Medium #2: Closed JSON_KEYS allowlist rejects arbitrary keys and `"::"` IPv6 smuggling.
        for leak in [
            r#"{"a"::1%61%6c%69%63%65}"#,
            r#"{"state"::1%61%6c%69%63%65}"#,
            r#"{"a"::ffff:c000:20a}"#,
            r#"{"a"::1234:5678}"#,
            r#"{"a"::1}"#,
            r#"{"alice": 1}"#,
            r#"{"web01": 1}"#,
        ] {
            assert_eq!(code(&verify_sanitized_bytes(leak.as_bytes(), &guard).unwrap_err()), LEAK, "{leak}");
            assert_eq!(refused(leak, &guard), [true; 2], "{leak}");
        }

        // Every serialized JSON key (top-level and all 12 redaction_counts keys) is in JSON_KEYS.
        let full = SanitizedExportInput {
            summary_lines: vec![
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA bob@pc".into(),
                "Bearer secret-token aa:bb:cc:00:11:22 198.51.100.7".into(),
                "bob@example.test nas.local /home/example/.ssh http://example.test/a".into(),
                "0123456789abcdef0123456789abcdef01234567 web01 alice 192.0.2.10".into(),
            ],
            ..input()
        };
        let rendered = sanitize_incident(&full, &SALT).unwrap().to_json_bytes().unwrap();
        let val: serde_json::Value = serde_json::from_slice(&rendered).unwrap();
        let top = val.as_object().unwrap();
        for k in top.keys() {
            let quoted = format!("\"{k}\":");
            assert!(JSON_KEYS.contains(&quoted.as_str()), "missing top-level JSON key {quoted}");
        }
        let counts = top["redaction_counts"].as_object().unwrap();
        assert_eq!(counts.len(), 12, "expected all 12 redaction_counts keys, got {counts:?}");
        for k in counts.keys() {
            let quoted = format!("\"{k}\":");
            assert!(JSON_KEYS.contains(&quoted.as_str()), "missing redaction_counts JSON key {quoted}");
        }
    }

    #[test]
    fn a_name_in_a_field_that_is_kept_refuses_the_export() {
        let given = SanitizedExportInput { case_id: "case-alice-1".into(), ..input() };
        assert_eq!(code(&sanitize_incident(&given, &SALT).unwrap_err()), LEAK);
        let given = SanitizedExportInput { case_id: "case-192.0.2.10".into(), ..input() };
        assert_eq!(code(&sanitize_incident(&given, &SALT).unwrap_err()), LEAK);
    }

    #[test]
    fn input_that_is_not_what_it_says_is_refused() {
        for (given, wanted) in [
            (SanitizedExportInput { case_id: "a b".into(), ..input() }, INPUT),
            (SanitizedExportInput { case_id: String::new(), ..input() }, INPUT),
            (SanitizedExportInput { evidence_digest: Some("abc".into()), ..input() }, INPUT),
            (SanitizedExportInput { state: "<b>".into(), ..input() }, INPUT),
            (SanitizedExportInput { usernames: vec!["x".into(); MAX_ITEMS + 1], ..input() }, LIMIT),
            (SanitizedExportInput { usernames: vec!["x".repeat(MAX_NAME_CHARS + 1)], ..input() }, LIMIT),
            (SanitizedExportInput { summary_lines: vec!["x".repeat(MAX_TEXT_BYTES + 1)], ..input() }, LIMIT),
        ] {
            assert_eq!(code(&sanitize_incident(&given, &SALT).unwrap_err()), wanted);
        }
    }

    #[test]
    fn html_is_escaped_and_loads_nothing() {
        let hostile = "<script src=\"//example.test/x.js\">alert('1')</script><img onerror=x> & https://example.test";
        let given = SanitizedExportInput {
            rule_codes: vec![hostile.into()],
            summary_lines: vec![hostile.into()],
            timeline_notes: vec![hostile.into()],
            ai_verdict_summary: Some(hostile.into()),
            ..input()
        };
        let html = sanitize_incident(&given, &SALT).unwrap().to_standalone_html().unwrap();
        let lower = html.to_lowercase();
        for bad in ["<script", "<img", "<link", "http://", "https://", "src=\"", "href="] {
            assert!(!lower.contains(bad), "{bad}");
        }
        assert!(html.contains("&lt;script src=&quot;//example.test/x.js&quot;&gt;alert(&#39;1&#39;)"));
        assert!(html.contains("default-src 'none'") && html.contains("@media print"));
        assert!(html.contains(NOTICE) && html.contains(LIMITATION));
        assert!(html.starts_with("<!doctype html>") && html.ends_with("</html>\n"));
    }

    #[test]
    fn every_heading_of_the_page_is_known_to_the_check() {
        let mut export = sanitize_incident(&input(), &SALT).unwrap();
        for what in ["hardware_addresses", "host_names", "accounts", "keys", "long_hex", "links", "secrets"] {
            export.document.redaction_counts.insert(what, 1);
        }
        let html = export.render();
        let headings = Regex::new("<(?:dt|h2)>[^<]*</(?:dt|h2)>").unwrap();
        for heading in headings.find_iter(&html) {
            assert!(HEADINGS.contains(&heading.as_str()), "{}", heading.as_str());
        }
        // Names that are also the report's own words do not refuse it.
        let given = SanitizedExportInput {
            host_label: Some("Host".into()),
            usernames: vec!["user".into(), "severity".into()],
            ..input()
        };
        sanitize_incident(&given, &SALT).unwrap();
    }

    #[test]
    fn json_says_what_it_is() {
        let export = sanitize_incident(&input(), &SALT).unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&export.to_json_bytes().unwrap()).unwrap();
        assert_eq!(doc["schema"], SANITIZED_EXPORT_SCHEMA);
        assert_eq!(doc["notice"], NOTICE);
        assert_eq!(doc["export_sha256"], export.export_sha256());
        assert_eq!(doc["redaction_counts"]["addresses"], 1);
        let bare = spud_proto::digest(export.document()).unwrap();
        assert_eq!(bare.as_str(), export.export_sha256());
        // Deterministic.
        assert_eq!(
            export.to_json_bytes().unwrap(),
            sanitize_incident(&input(), &SALT).unwrap().to_json_bytes().unwrap()
        );
    }

    #[test]
    fn debug_shows_no_name() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        let export = sanitize_incident(&input(), &SALT).unwrap();
        let shown = format!("{:?} {guard:?} {export:?}", input()).to_lowercase();
        for name in ["web01", "alice", "192.0.2.10"] {
            assert!(!shown.contains(name), "{name}");
        }
    }

    #[test]
    fn a_stored_case_is_exported_without_its_names() {
        let dir = testkit::dir();
        let path = dir.path().join("queue.sqlite3");
        let q = testkit::queue(&path);
        let id = format!("evt-{DIGEST}");
        let event = json(serde_json::json!({
            "event_id": id.as_str(), "detector_severity": "high", "collector_id": "web01",
            "source_format": "wazuh", "signature_id": 5710, "category": "sshd, authentication_failed",
            "signature": "Failed login for alice at web01 from 198.51.100.7", "observed_at": 999,
            "src_ip": "198.51.100.7", "dst_ip": "192.0.2.10", "source_digest": DIGEST,
            "source_metadata": {"manager_name_claim": "siem01", "user": "alice"},
            "limitations": ["clock of siem01 is not checked"]
        }));
        let result = r#"{"reason":"looks_automated","status":"complete","summary_untrusted":"alice on web01"}"#;
        q.db.execute(
            "INSERT INTO events(id,body,body_digest,priority,created,updated,state,result) VALUES(?1,?2,?3,75,1000,1001,'needs_review',?4)",
            rusqlite::params![
                id,
                spud_proto::canonical::to_string(&event),
                spud_proto::digest::digest_value(&event).as_str(),
                result
            ],
        )
        .unwrap();
        drop(q);
        let queue = ReadOnlyQueue::open(&path, false).unwrap();
        let export = export_from_case_id(&queue, false, &id, &SALT).unwrap();
        let d = export.document();
        let (host, user) = (d.host_label.clone().unwrap(), &d.usernames[0]);
        assert_eq!(d.rule_codes, ["5710", "sshd", "authentication_failed"]);
        assert_eq!(d.source_ips.len(), 2);
        assert_eq!(
            d.summary_lines[0],
            format!("Detection: Failed login for {user} at {host} from {}", d.source_ips[0])
        );
        assert!(!d.summary_lines.iter().any(|l| l.contains("siem01")));
        assert_eq!(d.ai_verdict_summary.clone().unwrap(), format!("complete\nlooks_automated\n{user} on {host}"));
        assert_eq!((d.created_utc, d.updated_utc), (Some(1000), Some(1001)));
        assert_eq!(d.timeline_notes[0], "Observed: 1970-01-01T00:16:39Z");
        assert_eq!((d.state.as_str(), d.evidence_digest.as_deref()), ("needs_review", Some(DIGEST)));

        assert!(export_from_case_id(&queue, true, &id, &SALT).is_err());
        assert_eq!(code(&export_from_case_id(&queue, false, "evt-none", &SALT).unwrap_err()), "unknown_event");
    }

    /// The guard searches for all names of a case at once, and reads the longest at each place.
    /// A shorter name that stands alone where the longer one does not is still a survivor.
    #[test]
    fn a_shorter_name_inside_a_longer_one_still_refuses() {
        let given = SanitizedExportInput { usernames: vec!["alice".into(), "alice.bx".into()], ..input() };
        let guard = LeakGuard::new(&given, &SALT).unwrap();
        // `alice.bx` goes on into `y`; `alice` ends before a dot.
        assert_eq!(code(&verify_sanitized_bytes(b"seen alice.bxy today", &guard).unwrap_err()), LEAK);
        assert_eq!(code(&verify_sanitized_bytes(b"seen alice.bx today", &guard).unwrap_err()), LEAK);
        // Inside longer words only: no survivor.
        verify_sanitized_bytes(b"seen malice.bxy and alicex today", &guard).unwrap();
    }

    /// A synthetic credential, assembled at run time so the source holds none.
    fn cli_value(tag: &str) -> String {
        ["Sample", tag, "Only", "7f3"].concat()
    }

    /// Astra R7 P1 #3: a secret given to a flag after a blank, not after `=` or `:`, is removed;
    /// the flag stays readable.
    #[test]
    fn secret_command_flags_given_with_a_blank_are_removed() {
        let v = cli_value("Cli");
        let user = ["ops", ":", &v].concat();
        for (given, wanted) in [
            (format!("tool --password \"{v} x\" --verbose"), "tool --password [REDACTED-SECRET] --verbose".to_owned()),
            (format!("tool --password {v}"), "tool --password [REDACTED-SECRET]".into()),
            (format!("cli --token {v} next"), "cli --token [REDACTED-SECRET] next".into()),
            (format!("cli --api-key {v}"), "cli --api-key [REDACTED-SECRET]".into()),
            (format!("cli --apikey {v}"), "cli --apikey [REDACTED-SECRET]".into()),
            (format!("cli --client-secret '{v}'"), "cli --client-secret [REDACTED-SECRET]".into()),
            (format!("gpg --passphrase {v}"), "gpg --passphrase [REDACTED-SECRET]".into()),
            (format!("x --passwd {v}"), "x --passwd [REDACTED-SECRET]".into()),
            (format!("x --pass {v}"), "x --pass [REDACTED-SECRET]".into()),
            (format!("x --pass={v}"), "x --pass=[REDACTED-SECRET]".into()),
            (format!("x --pwd {v}"), "x --pwd [REDACTED-SECRET]".into()),
            (format!("x --secret {v}"), "x --secret [REDACTED-SECRET]".into()),
            (format!("x --auth-token {v}"), "x --auth-token [REDACTED-SECRET]".into()),
            (format!("x --access-token {v}"), "x --access-token [REDACTED-SECRET]".into()),
            (format!("x --refresh-token {v}"), "x --refresh-token [REDACTED-SECRET]".into()),
            (format!("x --private-key {v}"), "x --private-key [REDACTED-SECRET]".into()),
            (format!("x --signing-key {v}"), "x --signing-key [REDACTED-SECRET]".into()),
            (format!("x --webhook-secret {v}"), "x --webhook-secret [REDACTED-SECRET]".into()),
            (format!("x --DB-PASSWORD\t{v}"), "x --DB-PASSWORD\t[REDACTED-SECRET]".into()),
            (format!(r"x --token\t{v}"), r"x --token\t[REDACTED-SECRET]".into()),
            (format!("openssl enc -pass {v}"), "openssl enc -pass [REDACTED-SECRET]".into()),
            (format!("curl -u {user} -s"), "curl -u [REDACTED-SECRET] -s".into()),
            (format!("curl -U {user}"), "curl -U [REDACTED-SECRET]".into()),
            (format!("curl --user {user}"), "curl --user [REDACTED-SECRET]".into()),
            (format!("curl --user={user}"), "curl --user=[REDACTED-SECRET]".into()),
            (format!("curl --proxy-user \"{user}\""), "curl --proxy-user [REDACTED-SECRET]".into()),
            (format!("curl -H \"X-API-Key {v}\""), "curl -H \"X-API-Key [REDACTED-SECRET]\"".into()),
            (format!("X-Auth-Token {v}"), "X-Auth-Token [REDACTED-SECRET]".into()),
            (format!("Authorization: token {v}"), "Authorization: token [REDACTED-SECRET]".into()),
            // A long one is the bearer rule's, as before; a short one is this rule's.
            (format!("Authorization Basic {v}"), "Authorization [REDACTED-SECRET]".into()),
            (format!("Authorization: Basic {}", &v[..6]), "Authorization: Basic [REDACTED-SECRET]".into()),
            (format!("mysql -u ops -p{v} db"), "mysql -u ops -p[REDACTED-SECRET] db".into()),
            (format!("mysql -u ops -p {v}"), "mysql -u ops -p [REDACTED-SECRET]".into()),
            (format!("mysqldump -h db -p{v} all"), "mysqldump -h db -p[REDACTED-SECRET] all".into()),
            (format!("sshpass -p {v} ssh backup"), "sshpass -p [REDACTED-SECRET] ssh backup".into()),
            (format!("redis-cli -a {v} ping"), "redis-cli -a [REDACTED-SECRET] ping".into()),
            (format!("ldapsearch -x -D cn=admin,dc=example,dc=test -w {v} -b x"), "ldapsearch -x -D cn=admin,dc=example,dc=test -w [REDACTED-SECRET] -b x".into()),
            (format!("ssh-keygen -p -P {v} -N {v}x -f k"), "ssh-keygen -p -P [REDACTED-SECRET] -N [REDACTED-SECRET] -f k".into()),
            (format!("tool --token {v} --password {v}"), "tool --token [REDACTED-SECRET] --password [REDACTED-SECRET]".into()),
        ] {
            assert_eq!(line(&given), wanted, "{given}");
        }
        // A bearer header in any form, as before: nothing of the value is left.
        for given in [format!("curl --header \"Authorization Bearer {v}\""), format!("curl -H 'Authorization: Bearer {v}'"), format!("x --bearer {v}")] {
            let out = line(&given);
            assert!(!out.contains(&v) && out.contains("[REDACTED-SECRET]"), "{given} -> {out}");
        }
        // Each value is counted once, also where `=` was there already.
        let one = SanitizedExportInput { summary_lines: vec![format!("tool --password {v} --token={v} -u {user}")], ..input() };
        let export = sanitize_incident(&one, &SALT).unwrap();
        assert_eq!(export.document().redaction_counts.get("secrets"), Some(&3));
        let json = String::from_utf8(export.to_json_bytes().unwrap()).unwrap();
        for rendered in [json, export.to_standalone_html().unwrap()] {
            assert!(!rendered.contains(&v), "{rendered}");
        }
    }

    /// Ordinary commands keep every word, and a marker after a flag is no survivor.
    #[test]
    fn ordinary_commands_and_markers_after_a_flag_stay() {
        for clean in [
            "systemctl status sshd",
            "ssh -p 22 backup",
            "curl -s -L -o report.txt",
            "ls -la /etc",
            "sudo -u root systemctl restart sshd",
            "ps -u root -o pid",
            "grep -w pattern notes.txt",
            "docker run -p 8080 image",
            "mysql service restarted",
            "a by-pass of the filter, in a pass of the loop",
            "token expired; password rotation due",
            "tool --token-file /etc/tool/t --password-file /etc/tool/p",
            "the --verbose flag",
            "tool --token [REDACTED-SECRET] --password=[REDACTED-SECRET]",
            "curl -u [REDACTED-SECRET] -s",
            "font:16px system-ui,sans-serif",
        ] {
            assert_eq!(line(clean), clean);
        }
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        for clean in ["ssh -p 22 backup", "sudo -u root", "tool --token [REDACTED-SECRET] next", "curl -u [REDACTED-SECRET]", "--token"] {
            assert_eq!(refused(clean, &guard), [false; 2], "{clean}");
        }
    }

    /// The check reads a flag and its value on its own: a rendered export that still holds one
    /// is refused, whatever made it.
    #[test]
    fn a_secret_command_flag_that_survives_refuses_the_report() {
        let guard = LeakGuard::new(&input(), &SALT).unwrap();
        let v = cli_value("Left");
        let user = ["ops", ":", &v].concat();
        let leaks = [
            format!("--password {v}"),
            format!("--password \"{v}\""),
            format!("--token {v}"),
            format!("--api-key {v}"),
            format!("--secret {v}"),
            format!("--client-secret {v}"),
            format!("--passphrase {v}"),
            format!("--pass={v}"),
            format!("-u {user}"),
            format!("--user {user}"),
            format!("--proxy-user {user}"),
            format!("X-API-Key {v}"),
            format!("Authorization: token {v}"),
            format!("Authorization Bearer {v}"),
            format!("--token [REDACTED-SECRET]{v}"),
            format!("--password ,{v}"),
            format!("--token {v},tail"),
            format!("-u ops:,{v}"),
            format!("--proxy-user ops:{v},tail"),
        ];
        for leak in &leaks {
            assert_eq!(refused(leak, &guard), [true; 2], "{leak}");
            let raw = format!("tool {leak} done");
            assert_eq!(code(&verify_sanitized_bytes(raw.as_bytes(), &guard).unwrap_err()), LEAK, "{raw}");
            // What the check refuses, the scrubber removes.
            let out = line(&raw);
            assert!(!out.contains(&v) && !out.contains("tail") && !out.contains(','), "{raw} -> {out}");
        }
    }

    /// A batch's shared terms are its own salt's: another salt is refused.
    #[test]
    fn shared_terms_hold_only_for_their_own_salt() {
        let shared = SharedTerms::new(&["rack07-svc".to_owned()], &SALT).unwrap();
        assert!(shared.holds(" RACK07-svc ") && !shared.holds("rack07"));
        let scrub = |salt: &[u8; 32]| scrub_case(&input(), &[], Some(&shared), Vec::new(), salt).map(|_| ());
        scrub(&SALT).unwrap();
        assert_eq!(code(&scrub(&[8; 32]).unwrap_err()), INPUT);
        assert_eq!(code(&SharedTerms::new(&vec!["x".to_owned(); MAX_ITEMS + 1], &SALT).err().unwrap()), LIMIT);
    }

    #[test]
    fn ascii_case_folding_finds_what_unicode_case_folding_finds_without_k_or_s() {
        // Every ASCII character but `k` and `s`, closed under Unicode case folding: nothing
        // outside ASCII is in it. Searched for in every other character there is.
        let others: String = ('\u{80}'..=char::MAX).collect();
        let without = Regex::new(r"(?i)[\x00-\x4A\x4C-\x52\x54-\x6A\x6C-\x72\x74-\x7F]").unwrap();
        assert_eq!(without.find(&others), None);
        // The two that are not so, and why they are made as before.
        let with: Vec<char> =
            Regex::new(r"(?i)[kKsS]").unwrap().find_iter(&others).flat_map(|m| m.as_str().chars()).collect();
        assert_eq!(with, ['\u{17F}', '\u{212A}']);

        // Names made both ways find the same, where they are made with ASCII case folding.
        let ids = ["evt-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "case-0001"];
        let texts = [
            "evt-0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef seen".to_owned(),
            "xEVT-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef1".to_owned(),
            "Case-0001 and CASE-0001 and caſe-0001 and éCASE-0001é".to_owned(),
            "web01 WEB01 wéb01 ſilver KELVIN \u{212A}elvin bob".to_owned(),
        ];
        let sources = [
            format!("(?i){}", ids.map(regex::escape).join("|")),
            "(?i)web01|db02".to_owned(),
            "(?i)silver|kelvin".to_owned(),
            "(?i)wéb01".to_owned(),
        ];
        for source in &sources {
            let (fast, slow) = (name_regex(source).unwrap(), Regex::new(source).unwrap());
            for text in &texts {
                let found = |r: &Regex| r.find_iter(text).map(|m| m.range()).collect::<Vec<_>>();
                assert_eq!(found(&fast), found(&slow), "{source} {text}");
            }
        }
        // `k` and `s` are made as before: the long s and the Kelvin sign are found.
        let silver = name_regex("(?i)silver|kelvin").unwrap();
        assert_eq!(silver.find_iter("ſilver \u{212A}elvin").count(), 2);
    }
}
