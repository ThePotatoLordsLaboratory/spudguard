// Shared policy source, included in separate key-class modules. Local hooks
// select accepted algorithms and validate the key; authority types stay distinct.
use base64::Engine as _;
use sha2::{Digest, Sha256};
use spud_proto::Rejected;
use std::collections::BTreeSet;

/// Policy file budget.
pub const MAX_POLICY_BYTES: usize = 256 * 1024;
/// Non-comment rows.
pub const MAX_ROWS: usize = 256;
/// Bytes per line.
pub const MAX_LINE_BYTES: usize = 4096;
/// Total lines (including comments and blanks).
pub const MAX_LINES: usize = 4096;
/// Patterns per list.
pub const MAX_PATTERNS: usize = 32;
/// Bytes per pattern.
pub const MAX_PATTERN_BYTES: usize = 255;
/// Revoked keys.
pub const MAX_REVOKED: usize = 1024;

const INVALID: Rejected = Rejected::new("policy_invalid");

/// A comma-separated pattern list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatternList {
    patterns: Vec<(bool, Vec<u8>)>,
}

/// Bounded, non-recursive glob: `*` matches any run (including empty), `?` one byte.
pub fn glob_match(pattern: &[u8], subject: &[u8]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while si < subject.len() {
        match pattern.get(pi) {
            Some(b'*') => {
                star = Some(pi);
                pi = pi.saturating_add(1);
                mark = si;
            }
            Some(&c) if c == b'?' || Some(&c) == subject.get(si) => {
                pi = pi.saturating_add(1);
                si = si.saturating_add(1);
            }
            _ => match star {
                Some(sp) => {
                    pi = sp.saturating_add(1);
                    mark = mark.saturating_add(1);
                    si = mark;
                }
                None => return false,
            },
        }
    }
    while pattern.get(pi) == Some(&b'*') {
        pi = pi.saturating_add(1);
    }
    pi == pattern.len()
}

impl PatternList {
    /// Parse a list. Bytes allowed in a pattern: printable ASCII except space, `,` and `"`.
    pub fn parse(s: &str) -> Result<Self, Rejected> {
        let mut patterns = Vec::new();
        for item in s.split(',') {
            let (neg, body) = match item.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, item),
            };
            if body.is_empty()
                || body.len() > MAX_PATTERN_BYTES
                || !body.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b',' && b != b'"')
            {
                return Err(INVALID);
            }
            patterns.push((neg, body.as_bytes().to_vec()));
            if patterns.len() > MAX_PATTERNS {
                return Err(INVALID);
            }
        }
        if !patterns.iter().any(|(neg, _)| !neg) {
            // A list of only negations can never authorize; refuse it as a configuration error.
            return Err(INVALID);
        }
        Ok(PatternList { patterns })
    }

    /// Positive match and no negated match.
    pub fn matches(&self, subject: &[u8]) -> bool {
        let mut positive = false;
        for (neg, p) in &self.patterns {
            if glob_match(p, subject) {
                if *neg {
                    return false;
                }
                positive = true;
            }
        }
        positive
    }
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a valid proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse `YYYYMMDDHHMMSSZ` (UTC, full seconds) into Unix seconds; calendar-checked, no normalization.
pub fn parse_time(s: &str) -> Result<i64, Rejected> {
    let b = s.as_bytes();
    if b.len() != 15 || b.get(14) != Some(&b'Z') {
        return Err(INVALID);
    }
    let digits = b.get(..14).ok_or(INVALID)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(INVALID);
    }
    let num = |from: usize, to: usize| -> Result<i64, Rejected> {
        let part = s.get(from..to).ok_or(INVALID)?;
        part.parse::<i64>().map_err(|_| INVALID)
    };
    let (year, month, day) = (num(0, 4)?, num(4, 6)?, num(6, 8)?);
    let (hour, minute, second) = (num(8, 10)?, num(10, 12)?, num(12, 14)?);
    if !(1970..=2099).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(INVALID);
    }
    let secs = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    if secs <= 0 {
        return Err(INVALID);
    }
    Ok(secs)
}

/// One validated row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerRow {
    /// Principal patterns.
    pub principals: PatternList,
    /// Namespace restriction (absent = any).
    pub namespaces: Option<PatternList>,
    /// Inclusive lower bound (Unix seconds).
    pub valid_after: Option<i64>,
    /// Inclusive upper bound (Unix seconds).
    pub valid_before: Option<i64>,
    /// Pinned key.
    pub key: PublicKey,
    /// Its canonical blob (compared byte-for-byte).
    pub key_blob: Vec<u8>,
}

impl SignerRow {
    fn permits(&self, principal: &str, namespace: &str, now_secs: i64) -> bool {
        self.principals.matches(principal.as_bytes())
            && self.namespaces.as_ref().is_none_or(|n| n.matches(namespace.as_bytes()))
            && self.valid_after.is_none_or(|a| now_secs >= a)
            && self.valid_before.is_none_or(|b| now_secs <= b)
    }
}

/// Split one whitespace-delimited field, honouring double quotes when `quoted`.
fn split_field(s: &str, quoted: bool) -> Result<(&str, &str), Rejected> {
    let mut in_quote = false;
    for (i, c) in s.char_indices() {
        match c {
            '"' if quoted => in_quote = !in_quote,
            ' ' | '\t' if !in_quote => {
                let field = s.get(..i).ok_or(INVALID)?;
                let rest = s.get(i..).ok_or(INVALID)?.trim_start_matches([' ', '\t']);
                return Ok((field, rest));
            }
            _ => {}
        }
    }
    if in_quote {
        return Err(INVALID);
    }
    Ok((s, ""))
}

#[derive(Default)]
struct Options {
    namespaces: Option<PatternList>,
    valid_after: Option<i64>,
    valid_before: Option<i64>,
}

fn quoted_value(v: &str) -> Result<&str, Rejected> {
    let inner = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).ok_or(INVALID)?;
    if inner.contains('"') || inner.contains('\\') || inner.is_empty() {
        return Err(INVALID);
    }
    Ok(inner)
}

fn parse_options(s: &str) -> Result<Options, Rejected> {
    let mut out = Options::default();
    // Split on commas outside quotes.
    let mut tokens = Vec::new();
    let mut start = 0usize;
    let mut in_quote = false;
    for (i, c) in s.char_indices() {
        match c {
            '"' => in_quote = !in_quote,
            ',' if !in_quote => {
                tokens.push(s.get(start..i).ok_or(INVALID)?);
                start = i.saturating_add(1);
            }
            _ => {}
        }
    }
    if in_quote {
        return Err(INVALID);
    }
    tokens.push(s.get(start..).ok_or(INVALID)?);
    if tokens.len() > 8 {
        return Err(INVALID);
    }
    for tok in tokens {
        if tok.is_empty() {
            return Err(INVALID);
        }
        let (name, value) = match tok.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (tok, None),
        };
        match (name.to_ascii_lowercase().as_str(), value) {
            ("namespaces", Some(v)) if out.namespaces.is_none() => {
                out.namespaces = Some(PatternList::parse(quoted_value(v)?)?);
            }
            ("valid-after", Some(v)) if out.valid_after.is_none() => {
                out.valid_after = Some(parse_time(quoted_value(v)?)?)
            }
            ("valid-before", Some(v)) if out.valid_before.is_none() => {
                out.valid_before = Some(parse_time(quoted_value(v)?)?);
            }
            // cert-authority: certificate verification is deferred (REA baseline).
            _ => return Err(INVALID),
        }
    }
    if let (Some(a), Some(b)) = (out.valid_after, out.valid_before)
        && b <= a
    {
        return Err(INVALID);
    }
    Ok(out)
}

fn parse_row(line: &str) -> Result<SignerRow, Rejected> {
    if line.starts_with('"') {
        return Err(INVALID);
    }
    let (principals, rest) = split_field(line, false)?;
    let principals = PatternList::parse(principals)?;
    let (second, rest) = split_field(rest, true)?;
    let (options, keytype, rest) = if is_key_type(second) {
        (Options::default(), second, rest)
    } else {
        let opts = parse_options(second)?;
        let (kt, rest) = split_field(rest, false)?;
        (opts, kt, rest)
    };
    if !is_key_type(keytype) {
        return Err(INVALID);
    }
    let (b64, _comment) = split_field(rest, false)?;
    if b64.is_empty() || b64.len() > 2048 {
        return Err(INVALID);
    }
    let blob = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| INVALID)?;
    let key = parse_policy_key(&blob)?;
    if key.algorithm() != keytype || key.to_blob() != blob {
        return Err(INVALID);
    }
    Ok(SignerRow {
        principals,
        namespaces: options.namespaces,
        valid_after: options.valid_after,
        valid_before: options.valid_before,
        key,
        key_blob: blob,
    })
}

/// An immutable, validated signer-policy generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerPolicy {
    rows: Vec<SignerRow>,
    revoked: BTreeSet<[u8; 32]>,
    raw: Vec<u8>,
    generation: [u8; 32],
}

/// The authorized signer: the only value admission accepts as signature authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSigner {
    /// The trusted expected principal that matched.
    pub principal: String,
    /// Algorithm.
    pub algorithm: &'static str,
    /// Full-key digest.
    pub key_digest: [u8; 32],
    /// Namespace.
    pub namespace: String,
    /// Message hash algorithm.
    pub hash_alg: HashAlg,
    /// `H(message)`.
    pub message_digest: Vec<u8>,
    /// Authenticated flags.
    pub flags: u8,
    /// Authenticated counter (audit metadata).
    pub counter: u32,
    /// Policy generation that authorized it.
    pub policy_generation: [u8; 32],
}

impl SignerPolicy {
    /// Parse a whole policy file atomically.
    pub fn parse(bytes: &[u8]) -> Result<Self, Rejected> {
        if bytes.len() > MAX_POLICY_BYTES {
            return Err(Rejected::new("input_too_large"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| INVALID)?;
        let mut rows = Vec::new();
        for (i, raw) in text.split('\n').enumerate() {
            if i >= MAX_LINES {
                return Err(INVALID);
            }
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if line.len() > MAX_LINE_BYTES || line.chars().any(|c| c.is_control() && c != '\t') {
                return Err(INVALID);
            }
            let trimmed = line.trim_start_matches([' ', '\t']);
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            rows.push(parse_row(trimmed)?);
            if rows.len() > MAX_ROWS {
                return Err(INVALID);
            }
        }
        if rows.is_empty() {
            return Err(INVALID);
        }
        let mut policy = SignerPolicy { rows, revoked: BTreeSet::new(), raw: bytes.to_vec(), generation: [0; 32] };
        policy.generation = policy.compute_generation(b"");
        Ok(policy)
    }

    fn compute_generation(&self, revoked_raw: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"spudguard.signer-policy.v1\0");
        h.update(Sha256::digest(&self.raw));
        h.update(Sha256::digest(revoked_raw));
        h.finalize().into()
    }

    /// Attach a revocation list: one `sha256:<64 hex>` full-key digest per line;
    /// blank lines and `#` comments allowed. Any malformed line rejects the list.
    pub fn with_revoked(mut self, bytes: &[u8]) -> Result<Self, Rejected> {
        if bytes.len() > MAX_POLICY_BYTES {
            return Err(Rejected::new("input_too_large"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| INVALID)?;
        let mut revoked = BTreeSet::new();
        for raw in text.split('\n') {
            let line = raw.trim_matches([' ', '\t', '\r']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let hexpart = line.strip_prefix("sha256:").ok_or(INVALID)?;
            if hexpart.len() != 64 || !hexpart.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err(INVALID);
            }
            let mut d = [0u8; 32];
            hex::decode_to_slice(hexpart, &mut d).map_err(|_| INVALID)?;
            revoked.insert(d);
            if revoked.len() > MAX_REVOKED {
                return Err(INVALID);
            }
        }
        self.revoked = revoked;
        self.generation = self.compute_generation(bytes);
        Ok(self)
    }

    /// Generation digest (binds the exact policy and revocation bytes).
    pub fn generation(&self) -> [u8; 32] {
        self.generation
    }

    /// Exact original policy bytes (generation identity; the command gets selected validated rows).
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Retain complete allowing original rows for the independently pinned key,
    /// principal, namespace and verification time. Preserve every selected row's
    /// options for OpenSSH to check independently; omit disallowing alternatives.
    pub(crate) fn selected_rows(
        &self,
        digest: &[u8; 32],
        principal: &str,
        namespace: &str,
        now_secs: i64,
    ) -> Result<Vec<u8>, Rejected> {
        if self.revoked.contains(digest) {
            return Err(Rejected::new("signer_revoked"));
        }
        let text = std::str::from_utf8(&self.raw).map_err(|_| INVALID)?;
        let mut out = Vec::new();
        for raw in text.lines() {
            let line = raw.trim_start_matches([' ', '\t']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let row = parse_row(line)?;
            if row.key.digest() == *digest && row.permits(principal, namespace, now_secs) {
                // Drop the optional comment, retaining all validated policy fields.
                let (_, rest) = split_field(line, false)?;
                let (second, rest) = split_field(rest, true)?;
                let rest = if is_key_type(second) { rest } else { split_field(rest, false)?.1 };
                let (b64, _) = split_field(rest, false)?;
                let end = line.len() - rest.len() + b64.len();
                out.extend_from_slice(line.get(..end).ok_or(INVALID)?.as_bytes());
                out.push(b'\n');
            }
        }
        if out.is_empty() {
            return Err(INVALID);
        }
        Ok(out)
    }

    /// Rows.
    pub fn rows(&self) -> &[SignerRow] {
        &self.rows
    }

    /// Authorize a cryptographically verified signature for a **trusted**
    /// expected principal and namespace at trusted time `now_secs`.
    pub fn authorize(
        &self,
        verified: &VerifiedSignature,
        expected_principal: &str,
        namespace: &str,
        now_secs: i64,
    ) -> Result<VerifiedSigner, Rejected> {
        if expected_principal.is_empty() || expected_principal.len() > crate::sshsig::MAX_IDENT_BYTES {
            return Err(Rejected::new("signer_not_authorized"));
        }
        if namespace != verified.namespace {
            return Err(Rejected::new("namespace_mismatch"));
        }
        if self.revoked.contains(&verified.key_digest) {
            return Err(Rejected::new("signer_revoked"));
        }
        let blob = verified.public_key.to_blob();
        let ok =
            self.rows.iter().any(|row| row.key_blob == blob && row.permits(expected_principal, namespace, now_secs));
        if !ok {
            return Err(Rejected::new("signer_not_authorized"));
        }
        Ok(VerifiedSigner {
            principal: expected_principal.to_owned(),
            algorithm: verified.algorithm,
            key_digest: verified.key_digest,
            namespace: verified.namespace.clone(),
            hash_alg: verified.hash_alg,
            message_digest: verified.message_digest.clone(),
            flags: verified.flags,
            counter: verified.counter,
            policy_generation: self.generation,
        })
    }
}
