//! One masking pass for the log text the sensor collects on request: a tailed line (`line_text`) and a journal message
//! (`message_text`). Without it those options sent a secret written into a log
//! line (a token in a URL, a `password=` pair, an authorization header) to the
//! manager unchanged.
//!
//! What is masked, each replaced by `[REDACTED]`:
//! - the value of a `key=value` pair, and the string value of a `"key": "value"`
//!   pair, whose key names a secret (the words of the argument policy in
//!   [`crate::audit_exec`], see [`secret_key`]). URL query parameters are such
//!   pairs: only the secret ones are masked, never the whole query;
//! - the credential after an authorization, proxy-authorization, cookie,
//!   `x-api-key` or `x-auth-token` header name, and after `Bearer` or `Basic`;
//! - the password of a URL's user information (`scheme://user:PASSWORD@host`);
//! - a token-shaped run (known token prefixes, AWS key ids, JWTs, long opaque
//!   runs of letters and digits; [`crate::audit_exec`]'s test).
//!
//! What stays readable, because the manager's decoders and rules read it: the
//! account (`user=`, `for <user>`, `Invalid user <name>`), the program and the
//! command, the source address, the outcome words, the working directory
//! (`PWD=`, which the sudo routine bindings compare), and the rest of a URL
//! (the web rules look for attack patterns in it, query string included).
//!
//! Bounds: one pass over the text, which is at most a line ([`crate::tail::MAX_LINE`])
//! or a journal message; the list of masked spans is at most [`MAX_SPANS`] long,
//! and once it is full the rest of the text is masked as one span.

/// The marker a masked span becomes.
pub const MASK: &str = "[REDACTED]";
/// Most masked spans kept apart in one text; past it, the rest is one span.
pub const MAX_SPANS: usize = 256;

/// Words that make a key a secret's name. The argument policy's list without
/// `pwd`: in log text `PWD=` is sudo's working directory, which detection reads.
const SECRET_WORDS: [&str; 16] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api-key",
    "api_key",
    "credential",
    "bearer",
    "private",
    "cookie",
    "auth",
    "access-key",
    "access_key",
    "signature",
];
const HEADERS: [&str; 5] = ["authorization:", "proxy-authorization:", "cookie:", "x-api-key:", "x-auth-token:"];
const SCHEMES: [&str; 2] = ["bearer ", "basic "];
/// Other schemes an `Authorization` value starts with (the IANA registry and common ones,
/// lower case). The scheme stays readable and the credential after it is masked, as after
/// `Bearer`; a first word not listed here is masked itself (it may be a bare key).
const OTHER_SCHEMES: [&str; 20] = [
    "token", "bot", "digest", "negotiate", "ntlm", "oauth", "apikey", "api-key", "key", "sso-key", "ssws",
    "dpop", "gnap", "hoba", "mutual", "vapid", "privatetoken", "concealed", "scram-sha-256", "aws4-hmac-sha256",
];

/// After an `Authorization` header name at `j`: when the value is a listed scheme other than
/// `Bearer`/`Basic` followed by a credential, the credential's span; `Err(at)` when the
/// credential is a parameter list (`Digest username="…", response="…"`, `AWS4-HMAC-SHA256
/// Credential=…, Signature=…`), whose secrets the pair and token rules mask, to be read on
/// from `at`; `Ok(None)` when the value is not such a scheme.
fn scheme_credential(b: &[u8], lb: &[u8], j: usize) -> Result<Option<(usize, usize)>, usize> {
    let word = bare_end(b, j);
    let listed = lb.get(j..word).is_some_and(|w| OTHER_SCHEMES.iter().any(|s| s.as_bytes() == w));
    if !listed || !matches!(b.get(word), Some(b' ' | b'\t')) {
        return Ok(None);
    }
    let mut k = word;
    while matches!(b.get(k), Some(b' ' | b'\t')) {
        k += 1;
    }
    let end = bare_end(b, k);
    let run = b.get(k..end).unwrap_or_default();
    if run.is_empty() {
        return Ok(None);
    }
    // `name=value` (or `name="value"`): a parameter, not base64 padding (`=` / `==`)
    // at a quoted token's end.
    let quoted_param = run
        .strip_suffix(b"=")
        .is_some_and(|name| !name.is_empty() && name.iter().all(|&c| key_byte(c)))
        && matches!(b.get(end), Some(b'"' | b'\''))
        && b.get(end + 1)
            .is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, b',' | b';' | b')' | b']' | b'}' | b'>'));
    let param = run.windows(2).any(|w| matches!(w, [b'=', n] if *n != b'=')) || quoted_param;
    if param { Err(k) } else { Ok(Some((k, end))) }
}

/// Does `key` (as written before `=` or `:`) name a secret?
pub fn secret_key(key: &str) -> bool {
    let k = key.trim_start_matches('-').to_ascii_lowercase();
    // `author`, `authority`, `oauth_state` and the like are not credentials; `auth`,
    // `auth_token`, `x-auth`, `authorization` are.
    let auth_only = |k: &str| {
        k.split(['_', '-', '.']).any(|part| matches!(part, "auth" | "authorization" | "authtoken"))
    };
    SECRET_WORDS.iter().any(|w| if *w == "auth" { auth_only(&k) } else { k.contains(w) })
}

fn key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// Characters of a token-shaped run (`=` ends a run, so a `key=value` pair is seen
/// as one; base64 padding is left after the masked run).
fn run_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-' | b'.')
}

/// A digest named by its algorithm (`SHA256:…`, as sshd prints a key fingerprint): public, kept.
const DIGEST_LABELS: [&str; 4] = ["sha256:", "sha512:", "sha1:", "md5:"];

/// Where a bare value starting at `at` ends.
fn bare_end(b: &[u8], at: usize) -> usize {
    let mut e = at;
    while let Some(&c) = b.get(e) {
        if c.is_ascii_whitespace() || matches!(c, b'&' | b';' | b',' | b'"' | b'\'' | b')' | b']' | b'}' | b'>') {
            break;
        }
        e += 1;
    }
    e
}

/// Where a quoted value starting after its opening quote `q` at `at` ends (at the closing quote).
fn quoted_end(b: &[u8], at: usize, q: u8) -> usize {
    let mut e = at;
    while let Some(&c) = b.get(e) {
        if c == b'\\' {
            e += 2;
            continue;
        }
        if c == q {
            return e;
        }
        e += 1;
    }
    b.len()
}

/// Mask `text`; returns the masked text and how many spans were masked.
pub fn mask(text: &str) -> (String, usize) {
    let b = text.as_bytes();
    let lower = text.to_ascii_lowercase();
    let lb = lower.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let add = |s: usize, e: usize, spans: &mut Vec<(usize, usize)>| {
        if e > s {
            spans.push((s, e.min(b.len())));
        }
    };
    let mut i = 0;
    while i < b.len() {
        if spans.len() >= MAX_SPANS {
            break;
        }
        let c = b.get(i).copied().unwrap_or(0);
        // `key=value` (a URL query parameter is one too).
        if c == b'=' {
            let mut k = i;
            while k > 0 && b.get(k - 1).copied().is_some_and(key_byte) {
                k -= 1;
            }
            let key = text.get(k..i).unwrap_or("");
            if !key.is_empty() && secret_key(key) {
                let (s, e) = match b.get(i + 1) {
                    Some(&q) if q == b'"' || q == b'\'' => (i + 2, quoted_end(b, i + 2, q)),
                    _ => (i + 1, bare_end(b, i + 1)),
                };
                add(s, e, &mut spans);
                i = e.max(i + 1);
                continue;
            }
        }
        // `"key": "value"`.
        if c == b'"' {
            let close = quoted_end(b, i + 1, b'"');
            let key = text.get(i + 1..close).unwrap_or("");
            let mut j = close + 1;
            while b.get(j).is_some_and(u8::is_ascii_whitespace) {
                j += 1;
            }
            if b.get(j) == Some(&b':') && secret_key(key) {
                j += 1;
                while b.get(j).is_some_and(u8::is_ascii_whitespace) {
                    j += 1;
                }
                if b.get(j) == Some(&b'"') {
                    let e = quoted_end(b, j + 1, b'"');
                    add(j + 1, e, &mut spans);
                    i = e.max(i + 1);
                    continue;
                }
            }
        }
        // Header names, then the credential (after a scheme word, if there is one).
        if let Some(h) = HEADERS.iter().find(|h| lb.get(i..).is_some_and(|r| r.starts_with(h.as_bytes()))) {
            let mut j = i + h.len();
            while b.get(j).is_some_and(|c| matches!(*c, b' ' | b'\t')) {
                j += 1;
            }
            if *h == "cookie:" {
                let e = b.iter().skip(j).position(|c| matches!(c, b'"' | b'\n' | b'\r')).map_or(b.len(), |n| j + n);
                add(j, e, &mut spans);
                i = e.max(i + 1);
                continue;
            }
            let scheme = if h.ends_with("authorization:") { scheme_credential(b, lb, j) } else { Ok(None) };
            if SCHEMES.iter().any(|s| lb.get(j..).is_some_and(|r| r.starts_with(s.as_bytes()))) {
                i = j;
            } else if let Ok(Some((s, e))) = scheme {
                add(s, e, &mut spans);
                i = e.max(i + 1);
                continue;
            } else if let Err(at) = scheme {
                i = at.max(i + 1);
                continue;
            } else {
                let e = bare_end(b, j);
                add(j, e, &mut spans);
                i = e.max(i + 1);
                continue;
            }
        }
        if let Some(s) = SCHEMES.iter().find(|s| lb.get(i..).is_some_and(|r| r.starts_with(s.as_bytes())))
            && (i == 0 || !b.get(i - 1).copied().is_some_and(|c| c.is_ascii_alphanumeric()))
        {
            let mut j = i + s.len();
            while b.get(j).is_some_and(|c| matches!(*c, b' ' | b'\t')) {
                j += 1;
            }
            let e = bare_end(b, j);
            add(j, e, &mut spans);
            i = e.max(i + 1);
            continue;
        }
        // `scheme://user:password@host`.
        if b.get(i..i + 3) == Some(b"://") {
            let start = i + 3;
            let end = b
                .iter()
                .skip(start)
                .position(|c| matches!(c, b'/' | b'?' | b'#' | b'"' | b'\'' | b'>') || c.is_ascii_whitespace())
                .map_or(b.len(), |n| start + n);
            if let Some(at) = b.get(start..end).and_then(|a| a.iter().rposition(|c| *c == b'@'))
                && let Some(colon) = b.get(start..start + at).and_then(|u| u.iter().position(|c| *c == b':'))
            {
                add(start + colon + 1, start + at, &mut spans);
            }
            i = start;
            continue;
        }
        // A token-shaped run.
        if run_byte(c) && (i == 0 || !b.get(i - 1).copied().is_some_and(run_byte)) {
            let mut e = i;
            while b.get(e).copied().is_some_and(run_byte) {
                e += 1;
            }
            let labelled = DIGEST_LABELS.iter().any(|l| lb.get(..i).is_some_and(|p| p.ends_with(l.as_bytes())));
            if !labelled && text.get(i..e).is_some_and(crate::audit_exec::looks_like_token) {
                add(i, e, &mut spans);
            }
            i = e.max(i + 1);
            continue;
        }
        i += 1;
    }
    if spans.len() >= MAX_SPANS && i < b.len() {
        add(i, b.len(), &mut spans);
    }
    if spans.is_empty() {
        return (text.to_owned(), 0);
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let (mut at, mut n) = (0usize, 0usize);
    for (s, e) in spans {
        if e <= at {
            continue;
        }
        let s = s.max(at);
        // Spans start and end at ASCII bytes, so these are character boundaries.
        out.push_str(text.get(at..s).unwrap_or(""));
        out.push_str(MASK);
        at = e;
        n += 1;
    }
    out.push_str(text.get(at..).unwrap_or(""));
    (out, n)
}

/// [`mask`] for raw bytes: text that is not UTF-8 is read as UTF-8 with
/// replacement characters first. `None` when nothing was masked (send the bytes
/// as they are).
pub fn mask_bytes(raw: &[u8]) -> Option<(String, usize)> {
    let text = String::from_utf8_lossy(raw);
    let (out, n) = mask(&text);
    (n > 0).then_some((out, n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(s: &str) -> String {
        mask(s).0
    }

    #[test]
    fn secrets_in_log_text_are_masked() {
        assert_eq!(
            m(r#"192.0.2.7 - - [27/Nov/2026:08:00:00 +0000] "GET /login?user=bob&password=hunter2&next=/home HTTP/1.1" 302 0"#),
            r#"192.0.2.7 - - [27/Nov/2026:08:00:00 +0000] "GET /login?user=bob&password=[REDACTED]&next=/home HTTP/1.1" 302 0"#
        );
        assert_eq!(m("Authorization: Bearer abc.def.ghi"), "Authorization: Bearer [REDACTED]");
        assert_eq!(m("header x-api-key: k123 sent"), "header x-api-key: [REDACTED] sent");
        assert_eq!(m(r#"{"user":"bob","api_key": "k-1","ok":true}"#), r#"{"user":"bob","api_key": "[REDACTED]","ok":true}"#);
        assert_eq!(m("db token=s3cr3t; next"), "db token=[REDACTED]; next");
        assert_eq!(m("fetch https://bob:pw@example.org/x"), "fetch https://bob:[REDACTED]@example.org/x");
        assert_eq!(m("key ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 used"), "key [REDACTED] used");
        assert_eq!(m("Cookie: a=1; b=2"), "Cookie: [REDACTED]");
        assert_eq!(mask("password='two words' x").0, "password='[REDACTED]' x");
        assert_eq!(mask("a=1 token=x token=y").1, 2);
    }

    /// An `Authorization` value with a scheme other than `Bearer`/`Basic`: the scheme stays,
    /// the credential goes. Before, only the scheme word was masked and a bot token with dots
    /// (neither a JWT nor an opaque run) or a short key went out readable.
    #[test]
    fn credentials_after_other_authorization_schemes_are_masked() {
        let bot = "MTIzNDU2Nzg5MDEyMzQ1Njc4.Gx1y2z.fake-signature-for-tests_0";
        assert_eq!(m(&format!("Authorization: Bot {bot}")), "Authorization: Bot [REDACTED]");
        assert_eq!(m(&format!("\"authorization: bot {bot}\" 200")), "\"authorization: bot [REDACTED]\" 200");
        assert_eq!(m("Authorization: Token k3y.v4lue"), "Authorization: Token [REDACTED]");
        assert_eq!(m("Proxy-Authorization: NTLM TlRMTVNTUAABAAAAB4IIog=="), "Proxy-Authorization: NTLM [REDACTED]");
        assert_eq!(
            m("\"Proxy-Authorization: NTLM TlRMTVNTUAABAAAAB4IIog==\" 200"),
            "\"Proxy-Authorization: NTLM [REDACTED]\" 200"
        );
        assert_eq!(m("\"Authorization: Token c2VjcmV0=\" 200"), "\"Authorization: Token [REDACTED]\" 200");
        assert_eq!(m("\"Authorization: Token c2VjcmV0=\""), "\"Authorization: Token [REDACTED]\"");
        assert_eq!(
            m(r#"{"hdr":"Authorization: Token c2VjcmV0="}"#),
            r#"{"hdr":"Authorization: Token [REDACTED]"}"#
        );
        assert_eq!(
            m("'Proxy-Authorization: NTLM TlRMTVNTUAABAAAAB4IIog==' 200"),
            "'Proxy-Authorization: NTLM [REDACTED]' 200"
        );
        assert_eq!(m("Authorization:\tBot\tk3y.v4lue"), "Authorization:\tBot\t[REDACTED]");
        // Parameter lists: the pair and token rules mask the secrets in them.
        assert_eq!(
            m(r#"Authorization: Token token="abc123", nonce="def456""#),
            r#"Authorization: Token token="[REDACTED]", nonce="def456""#
        );
        assert_eq!(
            m(r#"Authorization: Digest username="bob", response="6629fae49393a05397450978507c4ef1""#),
            r#"Authorization: Digest username="bob", response="[REDACTED]""#
        );
        assert_eq!(
            m("Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261209/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=fe5f80f77d5fa3beca038a248ff027d0"),
            "Authorization: AWS4-HMAC-SHA256 Credential=[REDACTED], SignedHeaders=host, Signature=[REDACTED]"
        );
        // A first word that is no listed scheme may be a bare key: it is masked, as before.
        assert_eq!(m("header Authorization: k123 sent"), "header Authorization: [REDACTED] sent");
        assert_eq!(m("Authorization: Bearer abc.def.ghi"), "Authorization: Bearer [REDACTED]");
    }

    #[test]
    fn what_detection_reads_stays() {
        for line in [
            "Failed password for invalid user admin from 192.0.2.5 port 50000 ssh2",
            "Invalid user oracle from 2001:db8::5 port 22",
            "Accepted publickey for bob from 192.0.2.9 port 4242 ssh2: ED25519 SHA256:AbCdEf0123456789AbCdEf0123456789AbCdEf01234",
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.5  user=root",
            "    bob : TTY=pts/0 ; PWD=/home/you ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx",
            r#"192.0.2.7 - - [27/Nov/2026:08:00:00 +0000] "GET /a/../../etc/passwd?q=%3Cscript%3E HTTP/1.1" 404 0"#,
            "author=alice authority=x oauth_state=y",
        ] {
            assert_eq!(mask(line), (line.to_owned(), 0), "{line}");
        }
    }

    #[test]
    fn spans_are_bounded() {
        let line = "token=x ".repeat(10_000);
        let (out, n) = mask(&line);
        assert_eq!(n, MAX_SPANS + 1);
        assert!(out.len() < line.len() * 2);
        // Not UTF-8: masked through the lossy reading.
        let (out, n) = mask_bytes(b"\xff secret=abc").unwrap();
        assert_eq!((out.as_str(), n), ("\u{fffd} secret=[REDACTED]", 1));
        assert!(mask_bytes(b"\xff plain").is_none());
    }
}
