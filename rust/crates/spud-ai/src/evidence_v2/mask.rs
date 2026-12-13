//! Masking of secrets in text written on the watched machine (part of [`super::clean::clean`]).
//!
//! No credential, key or token is ever sent to a model. Text from the watched machine can carry
//! one: a referer with `?token=`, an application's JSON line with `"password":"..."`, a header
//! `Authorization: Bearer ...`, a command line with `--password=...`. Every untrusted value goes
//! through [`super::clean::clean`], which calls [`mask`] first, so no caller can forget it.
//!
//! What is masked (each replaced value is one masking, and [`super::clean::Cleaned::cut`] says so):
//!
//! 1. The query and fragment of every URL-like word (a word with `://`, a path starting with
//!    `/`, or a `?` followed by `name=value`): removed up to the end of the URL. The password of
//!    `scheme://user:password@host` becomes the mark.
//! 2. The value of `key=value`, `key:value`, `"key":"value"` and `'key': value` whose key looks
//!    like a secret ([`is_secret_key`]), and the word after `--password` style flags.
//! 3. Header values: after `Authorization:`/`Proxy-Authorization:` the scheme word (`Bearer`,
//!    `Basic`, ...) stays and the credential is masked; after `Cookie:`/`Set-Cookie:` the rest of
//!    the quoted part (or of the line) is masked; after `X-Api-Key:` style headers the next word.
//!    `Bearer <word>` and `Basic <base64>` are masked anywhere.
//! 4. Flags of known commands whose value is a secret: `mysql -pSECRET`, `sshpass -p SECRET`,
//!    `redis-cli -a`, `ldapsearch -w`, `curl -u`, `openssl -pass`, `htpasswd -b`, `ssh-keygen -N`.
//! 5. Token-shaped runs: 32 or more hex digits, a JWT (`eyJ...` with two dots), known key prefixes
//!    (`ghp_`, `glpat-`, `xoxb-`, `sk-`, `AKIA`, ...), and long opaque runs (32 or more characters
//!    of letters and digits with few separators). A path keeps every other part: only the
//!    token-shaped part of `/var/lib/x/<64 hex>/merged` is masked.
//!
//! Account names, command names, paths, addresses and outcomes stay readable. Over-masking is
//! the safe failure. The mark is [`MASK`], the same one the manager's argument policy writes; a
//! value that already is the mark is left alone, so masking twice changes nothing.

/// What a masked value becomes.
pub const MASK: &str = "[REDACTED]";

/// Input beyond this many characters is not looked at (the shown value is far shorter); leaving
/// it out counts as one masking, so the value is cut.
const LOOK_AT: usize = 8192;

/// Words a secret key contains (lower case).
const SECRET_WORDS: [&str; 17] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api-key",
    "api_key",
    "credential",
    "cookie",
    "session",
    "sessid",
    "private_key",
    "private-key",
    "privatekey",
    "access_key",
    "access-key",
];

/// Header names whose value is a credential after an optional scheme word.
const AUTH_HEADERS: [&str; 2] = ["authorization", "proxy-authorization"];
/// Header names whose whole value is a credential.
const COOKIE_HEADERS: [&str; 2] = ["cookie", "set-cookie"];
/// Scheme words kept before a masked credential.
const SCHEMES: [&str; 6] = ["bearer", "basic", "token", "negotiate", "ntlm", "apikey"];
/// Prefixes of well-known keys.
const TOKEN_PREFIXES: [&str; 15] = [
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "sk-",
    "sk_live_",
    "rk_live_",
    "AIza",
];

/// Whether a key (`password`, `--db-password`, `X-Auth-Token`, `PHPSESSID`, ...) names a secret.
pub fn is_secret_key(key: &str) -> bool {
    let lower = key.trim_start_matches('-').to_ascii_lowercase();
    if lower.len() < 3 {
        return false;
    }
    if SECRET_WORDS.iter().any(|w| lower.contains(w)) {
        return true;
    }
    lower == "pwd"
        || lower.ends_with("_pwd")
        || lower.ends_with("-pwd")
        || lower == "pass"
        || lower.ends_with("_pass")
        || lower.ends_with("-pass")
        || lower == "auth"
        || lower.ends_with("_auth")
        || lower.ends_with("-auth")
        || lower.contains("authorization")
        || lower.contains("auth_token")
        || lower.contains("auth-token")
        || lower.contains("authtoken")
        || lower.contains("x-api-key")
}

/// A value that may stay under a secret-looking key: empty, already the mark, or the working
/// directory of `PWD=/path` (sudo's line names it so; it is a path, not a password).
fn keep_value(key: &str, value: &str) -> bool {
    value.is_empty()
        || value == MASK
        || mark_at(value).is_some()
        || value == "?"
        || (key.trim_start_matches('-').eq_ignore_ascii_case("pwd") && value.starts_with('/'))
}

/// The length of the mark, whole or cut short by a bound or the run rule (`[REDACT...`,
/// `[REDACTED...(+4)`), at the start of `text`: cleaning a cleaned value again must not mask
/// what is left of the mark.
fn mark_at(text: &str) -> Option<usize> {
    let common = text.bytes().zip(MASK.bytes()).take_while(|(a, b)| a == b).count();
    if common == MASK.len() {
        return Some(common);
    }
    (common >= 2 && text.as_bytes().get(common) == Some(&b'.')).then_some(common)
}

/// Whether `text` holds the mark, whole or cut short.
fn holds_mark(text: &str) -> bool {
    text.match_indices('[').any(|(at, _)| text.get(at..).and_then(mark_at).is_some())
}

fn key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn value_end(c: char) -> bool {
    c.is_whitespace() || matches!(c, '&' | ';' | ',' | '"' | '\'' | ')' | ']' | '}' | '<' | '>')
}

fn quote(c: char) -> bool {
    matches!(c, '"' | '\'')
}

/// Mask `raw`: the masked text and the number of values masked. Text past [`LOOK_AT`]
/// characters is left out and counts as one masking, so the value is always cut: never a
/// shortened (or empty) value that looks whole.
pub fn mask(raw: &str) -> (String, usize) {
    let mut text: String = raw.chars().take(LOOK_AT).collect();
    let mut left_out = 0;
    if text.len() < raw.len() {
        // The last word may be a part of a secret: leave it out.
        let keep = text.rfind(char::is_whitespace).unwrap_or(0);
        text.truncate(keep);
        left_out = 1;
    }
    let (text, a) = words(&text);
    let (text, b) = pairs(&text);
    let (text, c) = tokens(&text);
    (text, a + b + c + left_out)
}

/// Mask command-line arguments, in order: the flags of a known command carry over from one
/// argument to the next (`mysql`, `-pSECRET`). Each result still goes through [`mask`].
pub fn mask_args(args: &[String]) -> (Vec<String>, usize) {
    let mut state = Words::default();
    let mut count = 0;
    let out = args
        .iter()
        .map(|a| match state.word(a) {
            Some(masked) => {
                count += 1;
                masked
            }
            None => a.clone(),
        })
        .collect();
    (out, count)
}

/// What the next word must have masked.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Next {
    #[default]
    Nothing,
    /// The next word is a secret.
    Word,
    /// The next word, when it has a token's shape (after `Bearer`).
    Bearer,
    /// The next word, when it has base64's shape (after `Basic`).
    Basic,
    /// The next word is a scheme (kept) or a credential (masked).
    SchemeOrWord,
    /// Every word to the end of the quoted part, or of the line.
    Rest,
}

type Flags = (&'static [&'static str], &'static [&'static str]);

#[derive(Default)]
struct Words {
    next: Next,
    /// Flags of the last known command: those whose value is the next word, those whose value
    /// is attached.
    flags: Flags,
}

/// Per-command short flags whose value is a secret: (next word, attached).
fn command_flags(base: &str) -> Option<Flags> {
    Some(match base {
        "mysql" | "mysqldump" | "mysqladmin" | "mariadb" | "mariadb-dump" | "mysqlimport" => (&[], &["-p"]),
        "sshpass" | "useradd" | "usermod" | "chpasswd" => (&["-p"], &[]),
        "redis-cli" => (&["-a"], &[]),
        "ldapsearch" | "ldapmodify" | "ldapadd" | "ldapdelete" | "ldappasswd" => (&["-w"], &[]),
        "curl" => (&["-u", "--user", "--proxy-user", "-U"], &[]),
        "openssl" => (&["-passin", "-passout", "-pass", "-k"], &[]),
        "htpasswd" => (&["-b"], &[]),
        "ssh-keygen" => (&["-N", "-P"], &[]),
        "smbclient" => (&["-U"], &[]),
        _ => return None,
    })
}

/// Split a word into leading punctuation, its middle and trailing punctuation.
fn trim_word(word: &str) -> (&str, &str, &str) {
    let edge = |c: char| matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | '{' | '}');
    let start = word.len() - word.trim_start_matches(edge).len();
    let middle = word.get(start..).unwrap_or_default();
    let end = middle.trim_end_matches(edge).len();
    (word.get(..start).unwrap_or_default(), middle.get(..end).unwrap_or_default(), middle.get(end..).unwrap_or_default())
}

/// The word masked, keeping its edge punctuation; `None` when it is empty or holds the mark
/// already (by the manager's argument policy or an earlier pass, whole or cut short).
fn masked_word(word: &str) -> Option<String> {
    let (lead, middle, tail) = trim_word(word);
    (!middle.is_empty() && !holds_mark(word)).then(|| format!("{lead}{MASK}{tail}"))
}

fn base64_shaped(s: &str) -> bool {
    s.len() >= 8
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'))
        && !s.chars().all(|c| c.is_ascii_lowercase())
}

impl Words {
    /// The word as it may be shown, when masking changed it.
    fn word(&mut self, word: &str) -> Option<String> {
        let (lead, middle, tail) = trim_word(word);
        match std::mem::take(&mut self.next) {
            Next::Word => return masked_word(word),
            Next::Bearer if middle.len() >= 8 => return masked_word(word),
            Next::Basic if base64_shaped(middle) => return masked_word(word),
            Next::SchemeOrWord => {
                if SCHEMES.iter().any(|s| middle.eq_ignore_ascii_case(s)) {
                    self.next = Next::Word;
                    return None;
                }
                return masked_word(word);
            }
            Next::Rest => {
                // Up to a closing quote, which ends the header's value.
                if let Some(at) = middle.find(quote) {
                    let rest = middle.get(at..).unwrap_or_default();
                    return Some(format!("{lead}{MASK}{rest}{tail}"));
                }
                if !tail.contains(quote) {
                    self.next = Next::Rest;
                }
                return masked_word(word);
            }
            Next::Nothing | Next::Bearer | Next::Basic => {}
        }
        // Every branch below still strips a URL's query in the same word (a word can look like a
        // header name and hold a URL too).
        // A new command in the same line starts without flags.
        if matches!(middle, "|" | "||" | "&&" | "&") || word.ends_with(';') {
            self.flags = Flags::default();
        }
        // A known command sets its flags; its own word is shown.
        let base = middle.rsplit_once('=').map_or(middle, |(_, v)| v);
        let base = base.rsplit('/').next().unwrap_or(base);
        if let Some(flags) = command_flags(base) {
            self.flags = flags;
            return url(word);
        }
        let (next_flags, attached) = self.flags;
        if next_flags.contains(&middle) {
            self.next = Next::Word;
            return url(word);
        }
        if let Some(flag) = attached.iter().find(|f| middle.starts_with(**f) && middle.len() > f.len()) {
            return (!holds_mark(word)).then(|| format!("{lead}{flag}{MASK}{tail}"));
        }
        // Headers and `key: value`.
        // The name may follow an opening quote in the same word (`h="Cookie:`).
        let name = middle.strip_suffix(':').and_then(|n| n.rsplit(quote).next());
        if let Some(name) = name.filter(|n| !n.is_empty() && n.chars().all(key_char)) {
            let lower = name.to_ascii_lowercase();
            if AUTH_HEADERS.contains(&lower.as_str()) {
                self.next = Next::SchemeOrWord;
            } else if COOKIE_HEADERS.contains(&lower.as_str()) {
                // To the closing quote, or to the end of the line.
                self.next = Next::Rest;
            } else if is_secret_key(name) {
                self.next = Next::Word;
            }
            return url(word);
        }
        // `--password secret`.
        if middle.starts_with('-') && !middle.contains('=') && is_secret_key(middle) {
            self.next = Next::Word;
            return url(word);
        }
        // `Bearer <token>` and `Basic <base64>` anywhere.
        if middle.eq_ignore_ascii_case("bearer") {
            self.next = Next::Bearer;
            return url(word);
        }
        if middle.eq_ignore_ascii_case("basic") {
            self.next = Next::Basic;
            return url(word);
        }
        url(word)
    }
}

/// A URL-like word without its query and fragment, and without a password in its user part.
fn url(word: &str) -> Option<String> {
    let mut out = String::with_capacity(word.len());
    let mut changed = false;
    let mut rest = word;
    while let Some(at) = rest.find(['?', '#']) {
        let prefix = rest.get(..at).unwrap_or_default();
        let after = rest.get(at + 1..).unwrap_or_default();
        out.push_str(prefix);
        let (_, path, _) = trim_word(&out);
        let path = path.rsplit_once('=').map_or(path, |(_, v)| v);
        let first_part = after.split(['&', ';', '#', '"', '\'', '<', '>', ')', ']']).next().unwrap_or_default();
        // A `?` alone does not make a query: cleaning writes `?` for hidden characters.
        let query = rest.get(at..at + 1) == Some("?") && first_part.contains('=');
        let fragment = rest.get(at..at + 1) == Some("#") && (out.contains("://") || path.starts_with('/'));
        if query || fragment {
            let end = after.find(['"', '\'', '<', '>', ')', ']']).unwrap_or(after.len());
            rest = after.get(end..).unwrap_or_default();
            changed = true;
        } else {
            out.push_str(rest.get(at..at + 1).unwrap_or_default());
            rest = after;
        }
    }
    out.push_str(rest);
    if let Some((scheme, rest)) = out.split_once("://") {
        let authority_end = rest.find(['/', '?', '#', '"', '\'']).unwrap_or(rest.len());
        let authority = rest.get(..authority_end).unwrap_or_default();
        if let Some((userinfo, host)) = authority.rsplit_once('@')
            && let Some((user, password)) = userinfo.split_once(':')
            && password != MASK
        {
            out = format!("{scheme}://{user}:{MASK}@{host}{}", rest.get(authority_end..).unwrap_or_default());
            changed = true;
        }
    }
    changed.then_some(out)
}

/// Pass 1: words (URLs, headers, flags, schemes).
fn words(text: &str) -> (String, usize) {
    let mut state = Words::default();
    let mut out = String::with_capacity(text.len());
    let mut count = 0;
    let mut rest = text;
    while !rest.is_empty() {
        let space = rest.len() - rest.trim_start_matches(char::is_whitespace).len();
        out.push_str(rest.get(..space).unwrap_or_default());
        rest = rest.get(space..).unwrap_or_default();
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let word = rest.get(..end).unwrap_or_default();
        match state.word(word) {
            Some(masked) => {
                out.push_str(&masked);
                count += 1;
            }
            None => out.push_str(word),
        }
        rest = rest.get(end..).unwrap_or_default();
    }
    (out, count)
}

/// The end of a quoted value starting after its opening quote at `from`: the index of the
/// closing quote (`escaped`: the closing quote is preceded by a backslash), or the end.
fn quoted_end(cs: &[char], from: usize, q: char, escaped: bool) -> usize {
    let mut i = from;
    while let Some(&c) = cs.get(i) {
        if escaped {
            if c == '\\' && cs.get(i + 1) == Some(&q) {
                return i;
            }
        } else if c == '\\' {
            i += 2;
            continue;
        } else if c == q {
            return i;
        }
        i += 1;
    }
    cs.len()
}

fn skip_spaces(cs: &[char], mut i: usize) -> usize {
    while cs.get(i).is_some_and(|c| *c == ' ' || *c == '\t') {
        i += 1;
    }
    i
}

fn collect(cs: &[char], from: usize, to: usize) -> String {
    cs.get(from..to).map(|s| s.iter().collect()).unwrap_or_default()
}

/// Write the value starting at `k` (quoted or bare) masked or kept; the index after it.
fn value_at(cs: &[char], k: usize, key: &str, out: &mut String, count: &mut usize) -> usize {
    // Masked already (the mark whole or cut short): keep the rest of the value as it is.
    let rest = collect(cs, k, cs.len());
    if mark_at(&rest).is_some() {
        let mut end = k;
        while cs.get(end).is_some_and(|c| !c.is_whitespace()) {
            end += 1;
        }
        out.push_str(&collect(cs, k, end));
        return end;
    }
    let escaped = cs.get(k) == Some(&'\\') && cs.get(k + 1).is_some_and(|c| quote(*c));
    let open = if escaped { k + 1 } else { k };
    let (start, end, after) = match cs.get(open) {
        Some(&q) if quote(q) => {
            let end = quoted_end(cs, open + 1, q, escaped);
            out.push_str(&collect(cs, k, open + 1));
            (open + 1, end, end)
        }
        _ => {
            let mut end = k;
            while cs.get(end).is_some_and(|c| !value_end(*c) && !(*c == '\\' && cs.get(end + 1).is_some_and(|n| quote(*n)))) {
                end += 1;
            }
            (k, end, end)
        }
    };
    let value = collect(cs, start, end);
    if keep_value(key, &value) {
        out.push_str(&value);
    } else {
        out.push_str(MASK);
        *count += 1;
    }
    after
}

/// Pass 2: `key=value`, glued `key:value`, and JSON or quoted `"key": value` with a secret key.
fn pairs(text: &str) -> (String, usize) {
    let cs: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut count = 0;
    let mut i = 0;
    while let Some(&c) = cs.get(i) {
        if quote(c) {
            // `"key"` (or `\"key\"`) then `:`.
            let mut j = i + 1;
            while cs.get(j).is_some_and(|x| key_char(*x)) {
                j += 1;
            }
            let key = collect(&cs, i + 1, j);
            let close = if cs.get(j) == Some(&'\\') && cs.get(j + 1) == Some(&c) { j + 1 } else { j };
            if j > i + 1 && cs.get(close) == Some(&c) {
                let colon = skip_spaces(&cs, close + 1);
                if cs.get(colon) == Some(&':') && is_secret_key(&key) {
                    let k = skip_spaces(&cs, colon + 1);
                    out.push_str(&collect(&cs, i, k));
                    i = value_at(&cs, k, &key, &mut out, &mut count);
                    continue;
                }
            }
            out.push(c);
            i += 1;
            continue;
        }
        if key_char(c) && (i == 0 || !cs.get(i - 1).is_some_and(|p| key_char(*p))) {
            let mut j = i;
            while cs.get(j).is_some_and(|x| key_char(*x)) {
                j += 1;
            }
            let key = collect(&cs, i, j);
            let glued_colon = cs.get(j) == Some(&':')
                && cs.get(j + 1).is_some_and(|n| !matches!(n, '/' | ':' | ' ' | '\t') && !n.is_whitespace());
            if (cs.get(j) == Some(&'=') || glued_colon) && is_secret_key(&key) {
                out.push_str(&collect(&cs, i, j + 1));
                i = value_at(&cs, j + 1, &key, &mut out, &mut count);
                continue;
            }
            out.push_str(&key);
            i = j;
            continue;
        }
        out.push(c);
        i += 1;
    }
    (out, count)
}

fn run_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '.' | '~' | '-')
}

/// A part of a run (between `/`, `.`, `=` and `~`) with a key's or a token's shape.
fn token_part(s: &str) -> bool {
    if TOKEN_PREFIXES.iter().any(|p| s.starts_with(p) && s.len() >= p.len() + 8) {
        return true;
    }
    if (s.starts_with("AKIA") || s.starts_with("ASIA"))
        && s.len() >= 20
        && s.chars().take(20).all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return true;
    }
    let hex = s.chars().filter(char::is_ascii_hexdigit).count();
    let digit = s.chars().any(|c| c.is_ascii_digit());
    if hex >= 32 && digit && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return true;
    }
    if s.len() < 32 || !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+')) {
        return false;
    }
    let upper = s.chars().any(|c| c.is_ascii_uppercase());
    let lower = s.chars().any(|c| c.is_ascii_lowercase());
    let separators = s.chars().filter(|c| matches!(c, '_' | '-')).count();
    digit && (upper || lower) && ((upper && lower) || separators * 6 < s.len())
}

/// A whole run that is standard base64 with `/` or `+` (a path never mixes those so).
fn base64_run(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    let slashes = body.chars().filter(|c| matches!(c, '/' | '+')).count();
    body.len() >= 32
        && !body.starts_with('/')
        && body.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'))
        && body.chars().any(|c| c.is_ascii_uppercase())
        && body.chars().any(|c| c.is_ascii_lowercase())
        && body.chars().any(|c| c.is_ascii_digit())
        && slashes * 8 <= body.len()
}

/// The JWT starting at `from` in `run`: its length when it has the shape.
fn jwt_at(run: &[char], from: usize) -> Option<usize> {
    if run.get(from..from + 3) != Some(&['e', 'y', 'J']) {
        return None;
    }
    let len = run.iter().skip(from).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')).count();
    let dots = run.iter().skip(from).take(len).filter(|c| **c == '.').count();
    (len >= 20 && dots >= 2).then_some(len)
}

fn mask_run(run: &[char], out: &mut String) -> usize {
    let text: String = run.iter().collect();
    if base64_run(&text) {
        out.push_str(MASK);
        return 1;
    }
    let mut count = 0;
    let mut i = 0;
    let boundary = |c: char| matches!(c, '/' | '.' | '=' | '~');
    while i < run.len() {
        if let Some(&c) = run.get(i).filter(|c| boundary(**c)) {
            out.push(c);
            i += 1;
            continue;
        }
        if let Some(len) = jwt_at(run, i) {
            out.push_str(MASK);
            count += 1;
            i += len;
            continue;
        }
        let mut j = i;
        while run.get(j).is_some_and(|c| !boundary(*c)) {
            j += 1;
        }
        let part = collect(run, i, j);
        if token_part(&part) {
            out.push_str(MASK);
            count += 1;
        } else {
            out.push_str(&part);
        }
        i = j;
    }
    count
}

/// Pass 3: token-shaped runs.
fn tokens(text: &str) -> (String, usize) {
    let cs: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut count = 0;
    let mut i = 0;
    while let Some(&c) = cs.get(i) {
        if !run_char(c) {
            out.push(c);
            i += 1;
            continue;
        }
        let mut j = i;
        while cs.get(j).is_some_and(|x| run_char(*x)) {
            j += 1;
        }
        count += mask_run(cs.get(i..j).unwrap_or_default(), &mut out);
        i = j;
    }
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn m(s: &str) -> String {
        mask(s).0
    }

    #[test]
    fn urls_lose_query_fragment_and_password_everywhere() {
        let line = r#"192.0.2.7 - - "GET /app HTTP/1.1" 200 512 "https://example.org/reset?token=3f9a77c2" "curl/8""#;
        assert_eq!(m(line), r#"192.0.2.7 - - "GET /app HTTP/1.1" 200 512 "https://example.org/reset" "curl/8""#);
        assert_eq!(m("GET /reset?token=abc#x 200"), "GET /reset 200");
        assert_eq!(m("next=login?user=robin&code=1"), "next=login");
        assert_eq!(m("fetch https://robin:hunter2@example.org/x"), "fetch https://robin:[REDACTED]@example.org/x");
        assert_eq!(m("what? why#not"), "what? why#not");
        // A word that ends like a header name still loses its URL's fragment.
        assert_eq!(m(";/#a0!'A0: x"), ";/'A0: x");
    }

    #[test]
    fn secret_keys_lose_their_values() {
        assert_eq!(m(r#"{"user":"robin","password":"hunter2","ok":true}"#), r#"{"user":"robin","password":"[REDACTED]","ok":true}"#);
        assert_eq!(m(r#"{"api_key": "abc", "n": 1}"#), r#"{"api_key": "[REDACTED]", "n": 1}"#);
        assert_eq!(m(r#"{\"token\":\"abc\"}"#), r#"{\"token\":\"[REDACTED]\"}"#);
        assert_eq!(m("{'secret': 'x y', 'a': 1}"), "{'secret': '[REDACTED]', 'a': 1}");
        assert_eq!(m("login user=robin password=hunter2 ok"), "login user=robin password=[REDACTED] ok");
        assert_eq!(m("db_pass=\"a b\" x=1"), "db_pass=\"[REDACTED]\" x=1");
        assert_eq!(m("PHPSESSID=abc; theme=dark"), "PHPSESSID=[REDACTED]; theme=dark");
        assert_eq!(m("token:abc123 rest"), "token:[REDACTED] rest");
        assert_eq!(m("PwD:0"), "PwD:[REDACTED]");
        // A word that holds something like a cut mark still loses its URL query.
        assert_eq!(m("x ?0$0AA=0![R.!!A0 y"), "x  y");
        // A mark cut short by a bound stays as it is.
        assert_eq!(mask("x pwd:[REDACT..."), ("x pwd:[REDACT...".to_owned(), 0));
        assert_eq!(mask("Password: [RED..."), ("Password: [RED...".to_owned(), 0));
        assert_eq!(mask("pwd:[REDACTED...."), ("pwd:[REDACTED....".to_owned(), 0));
        assert_eq!(mask("pwd:[REDACTED...(+4) x"), ("pwd:[REDACTED...(+4) x".to_owned(), 0));
        // A value that only starts like the mark is masked.
        assert_eq!(m("pwd:[Rabbit1"), "pwd:[REDACTED]");
        assert_eq!(mask("PwD:[REDACTED]"), ("PwD:[REDACTED]".to_owned(), 0));
        assert_eq!(m("Password: hunter2 accepted"), "Password: [REDACTED] accepted");
        // Kept: the working directory, sudo's fields, audit keys, signature ids.
        let sudo = "robin : TTY=pts/1 ; PWD=/srv/build ; USER=root ; COMMAND=/usr/bin/ls -l";
        assert_eq!(m(sudo), sudo);
        let audit = r#"type=USER_AUTH pid=12 uid=0 auid=1000 ses=3 msg='op=PAM:authentication acct="robin" exe="/usr/bin/sudo" res=success' key="sshd_config""#;
        assert_eq!(m(audit), audit);
        let pam = "pam_unix(sshd:session): session opened for user robin(uid=1000) by (uid=0)";
        assert_eq!(m(pam), pam);
        assert_eq!(m("sid=2100498 msg=GPL ATTACK"), "sid=2100498 msg=GPL ATTACK");
    }

    #[test]
    fn headers_and_schemes_lose_their_credentials() {
        assert_eq!(m("Authorization: Bearer abcdef123456 next"), "Authorization: Bearer [REDACTED] next");
        assert_eq!(m(r#""Authorization: Basic cm9iaW46aHVudGVyMg==""#), r#""Authorization: Basic [REDACTED]""#);
        assert_eq!(m("authorization: s3cr3tvalue x"), "authorization: [REDACTED] x");
        assert_eq!(m(r#"h="Cookie: a=1; b=2" path=/x"#), r#"h="Cookie: [REDACTED]; [REDACTED]" path=/x"#);
        assert_eq!(m("Set-Cookie: sid=1; Path=/"), "Set-Cookie: [REDACTED]; [REDACTED]");
        assert_eq!(m("X-Api-Key: k-123 GET"), "X-Api-Key: [REDACTED] GET");
        assert_eq!(m("sent bearer eyJabc.def.ghi1234567890"), "sent bearer [REDACTED]");
        assert_eq!(m("basic authentication failed"), "basic authentication failed");
        assert_eq!(m("invalid bearer token"), "invalid bearer token");
    }

    #[test]
    fn command_lines_lose_secret_flags() {
        assert_eq!(m("mysql -u robin -pS3cretPass db"), "mysql -u robin -p[REDACTED] db");
        assert_eq!(m("COMMAND=/usr/bin/mysql -pS3cret"), "COMMAND=/usr/bin/mysql -p[REDACTED]");
        assert_eq!(m("/usr/bin/mysql -p[REDACTED]"), "/usr/bin/mysql -p[REDACTED]");
        assert_eq!(m("app --password=hunter2 --user robin"), "app --password=[REDACTED] --user robin");
        assert_eq!(m("app --db-password hunter2 --verbose"), "app --db-password [REDACTED] --verbose");
        assert_eq!(m("sshpass -p hunter2 ssh -p 22 host-a"), "sshpass -p [REDACTED] ssh -p [REDACTED] host-a");
        assert_eq!(m("curl -u robin:hunter2 https://example.org/"), "curl -u [REDACTED] https://example.org/");
        assert_eq!(m("mkdir -p /srv/x; ssh -p 22 host-a"), "mkdir -p /srv/x; ssh -p 22 host-a");
        let (args, n) = mask_args(&["mysql".into(), "-u".into(), "robin".into(), "-pS3cret".into()]);
        assert_eq!(args, ["mysql", "-u", "robin", "-p[REDACTED]"]);
        assert_eq!(n, 1);
    }

    #[test]
    fn token_shaped_runs_are_masked_and_paths_stay() {
        let hex = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(m(&format!("session id {hex} ok")), "session id [REDACTED] ok");
        assert_eq!(m(&format!("/var/lib/docker/overlay2/{hex}/merged")), "/var/lib/docker/overlay2/[REDACTED]/merged");
        assert_eq!(m("key ghp_abcdefghijklmnop1234 x"), "key [REDACTED] x");
        assert_eq!(m("AKIAABCDEFGHIJKLMNOP x"), "[REDACTED] x");
        assert_eq!(m("t eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlX2hlcmU"), "t [REDACTED]");
        assert_eq!(m("k Zm9vYmFyYmF6cXV4/Zm9vYmFyYmF6cXV4Zm9vYmFy+QQ== x"), "k [REDACTED] x");
        assert_eq!(m("tok aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5 x"), "tok [REDACTED] x");
        for kept in [
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/home/alice/backup-2024-11-20-full-database-dump.tar.gz",
            "/etc/systemd/system/update-helper.service",
            "Accepted publickey for robin from 192.0.2.10 port 50122 ssh2",
            "2001:db8::1 02:00:5e:00:53:01 host-a.example.org",
            "lib/x86_64-linux-gnu/Xorg/modules/drivers",
        ] {
            assert_eq!(m(kept), kept);
        }
    }

    #[test]
    fn what_is_not_read_counts_as_masked() {
        // The part past the look-at limit is left out: that is counted, so the value is cut.
        assert_eq!(mask(&"x".repeat(LOOK_AT + 1)), (String::new(), 1));
        assert_eq!(mask(&format!("ok {}", "x".repeat(LOOK_AT))), ("ok".to_owned(), 1));
        // At the limit everything is read and nothing is counted.
        assert_eq!(mask(&"x ".repeat(LOOK_AT / 2)).1, 0);
    }

    proptest! {
        #[test]
        fn masking_twice_changes_nothing(raw in "[ -~]{0,300}") {
            let once = m(&raw);
            let (twice, n) = mask(&once);
            prop_assert_eq!(&twice, &once);
            prop_assert_eq!(n, 0);
        }
    }
}
