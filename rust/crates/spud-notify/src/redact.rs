//! Brief label redaction: port of `brief._label` (brief.py sha256
//! `2e2c490ed5247dee3d4a9387f428295877fc65730e08ee627c714ebf65010383`).
//!
//! In order, exactly as Python's `re.sub` calls (leftmost, non-overlapping,
//! greedy-with-backtracking semantics are emulated without a regex engine):
//! 1. IPv4 `\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b` → `[addr]`;
//! 2. IPv6-ish `\b[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}\b` → `[addr]`;
//! 3. `(?i)\b(user|usr|uid|account|login)\s*[=:]\s*\S+` → `\1=[redacted]`;
//! 4. drop every character outside `[A-Za-z0-9 ._:()/+\[\]=-]`, and then repeat 1-3 on exactly
//!    what is left (not in Python, which shows `192.0<.2.139` as an address and `"user":"alice"`
//!    as a name). Where something was dropped counts as a `\b`, so that joining two words hides
//!    neither: `host,192.0<.2.139` is `host[addr]`;
//! 5. cut to `limit` characters (`limit-1` plus `~`).
//!
//! `\b`, `\s` and case folding follow Python's Unicode rules, including the
//! four non-ASCII case equivalents (`ſ`, `ı`, `İ`, `K`), so a non-ASCII spelling
//! of a keyword is still redacted. Inputs are cut to [`MAX_LABEL_INPUT_CHARS`]
//! first (normalized labels are at most 240 characters); a cut input also loses
//! its last, possibly partial, whitespace-separated token, so the cut can never
//! turn an address or a `user=` value into a shape the patterns miss. Output is
//! ASCII.

use spud_proto::Value;

/// Python default `limit`.
pub const DEFAULT_LABEL_CHARS: usize = 48;
/// Bound on input characters examined.
pub const MAX_LABEL_INPUT_CHARS: usize = 4096;

fn is_word(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// A character of the label, and whether one was dropped just before it.
#[derive(Clone, Copy)]
struct Ch {
    c: char,
    cut: bool,
}

fn at(s: &[Ch], i: usize) -> Option<char> {
    s.get(i).map(|x| x.c)
}

fn cut_at(s: &[Ch], i: usize) -> bool {
    s.get(i).is_some_and(|x| x.cut)
}

fn word_at(s: &[Ch], i: usize) -> bool {
    at(s, i).is_some_and(is_word)
}

/// `\b`, or a place where something was dropped.
fn boundary(s: &[Ch], pos: usize) -> bool {
    let before = pos > 0 && word_at(s, pos - 1);
    before != word_at(s, pos) || cut_at(s, pos)
}

fn run(s: &[Ch], from: usize, pred: impl Fn(char) -> bool) -> usize {
    s.get(from..).map_or(0, |rest| rest.iter().take_while(|x| pred(x.c)).count())
}

fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

fn is_hex(c: char) -> bool {
    c.is_ascii_hexdigit()
}

fn match_ipv4(s: &[Ch], i: usize) -> Option<usize> {
    if !boundary(s, i) {
        return None;
    }
    let mut p = i;
    for _ in 0..3 {
        let n = run(s, p, is_digit);
        if !(1..=3).contains(&n) || at(s, p + n) != Some('.') {
            return None;
        }
        p += n + 1;
    }
    let n = run(s, p, is_digit).min(3);
    (1..=n).rev().map(|k| p + k).find(|end| boundary(s, *end))
}

fn ipv6_reps(s: &[Ch], pos: usize, count: usize) -> Option<usize> {
    if count < 7 && at(s, pos) == Some(':') {
        let h = run(s, pos + 1, is_hex).min(4);
        for k in (0..=h).rev() {
            if let Some(end) = ipv6_reps(s, pos + 1 + k, count + 1) {
                return Some(end);
            }
        }
    }
    if count >= 2 && boundary(s, pos) { Some(pos) } else { None }
}

fn match_ipv6(s: &[Ch], i: usize) -> Option<usize> {
    if !boundary(s, i) {
        return None;
    }
    let h = run(s, i, is_hex).min(4);
    (0..=h).rev().find_map(|k| ipv6_reps(s, i + k, 0))
}

/// Python `re.I` equality of a text char with an ASCII-lowercase pattern char.
fn ci_eq(c: char, p: char) -> bool {
    c.to_ascii_lowercase() == p
        || (p == 's' && c == '\u{17f}')
        || (p == 'i' && (c == '\u{131}' || c == '\u{130}'))
        || (p == 'k' && c == '\u{212a}')
}

const KEYWORDS: [&str; 5] = ["user", "usr", "uid", "account", "login"];

fn match_user(s: &[Ch], i: usize) -> Option<(usize, usize)> {
    if !boundary(s, i) {
        return None;
    }
    let klen = KEYWORDS.iter().find_map(|kw| {
        let n = kw.chars().count();
        let text = s.get(i..i + n)?;
        text.iter().zip(kw.chars()).all(|(x, p)| ci_eq(x.c, p)).then_some(n)
    })?;
    let mut p = i + klen;
    p += run(s, p, py_space);
    if !matches!(at(s, p), Some('=' | ':')) {
        return None;
    }
    p += 1;
    p += run(s, p, py_space);
    let tail = run(s, p, |c| !py_space(c));
    if tail == 0 { None } else { Some((klen, p + tail)) }
}

/// No address is longer, and a `user:` ending a longer value is in its last characters.
const OVERLAP_CHARS: usize = 40;

/// Where a match at `from` up to `end` is to end: what was dropped inside it may be where another
/// one starts that goes on past it (`192.0<.2.1,10.0<.0.7`, `"user":"x",<tab>"uid": "alice"`).
fn reach(s: &[Ch], from: usize, mut end: usize, matcher: impl Fn(&[Ch], usize) -> Option<(usize, usize)>) -> usize {
    let mut j = from + 1;
    loop {
        j = j.max(end.saturating_sub(OVERLAP_CHARS));
        if j >= end {
            return end;
        }
        if cut_at(s, j) {
            end = matcher(s, j).map_or(end, |(_, e)| e.max(end));
        }
        j += 1;
    }
}

/// `matcher` gives how much of a match to keep, and its end.
fn substitute(s: &[Ch], matcher: impl Fn(&[Ch], usize) -> Option<(usize, usize)>, replacement: &str) -> Vec<Ch> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match matcher(s, i) {
            Some((keep, end)) if end > i => {
                out.extend_from_slice(s.get(i..i + keep).unwrap_or_default());
                out.extend(replacement.chars().map(|c| Ch { c, cut: false }));
                i = reach(s, i, end, &matcher);
            }
            _ => {
                out.extend(s.get(i).copied());
                i += 1;
            }
        }
    }
    out
}

fn substitute_user(s: &[Ch]) -> Vec<Ch> {
    substitute(s, match_user, "=[redacted]")
}

fn substitute_all(s: &[Ch]) -> Vec<Ch> {
    let s = substitute(s, |s, i| match_ipv4(s, i).map(|end| (0, end)), "[addr]");
    let s = substitute(&s, |s, i| match_ipv6(s, i).map(|end| (0, end)), "[addr]");
    substitute_user(&s)
}

/// Drop all but what `keep` wants, marking where.
fn only(s: Vec<Ch>, keep: impl Fn(char) -> bool) -> Vec<Ch> {
    let mut cut = false;
    s.into_iter()
        .filter_map(|x| {
            cut |= x.cut || !keep(x.c);
            keep(x.c).then(|| Ch { c: x.c, cut: std::mem::take(&mut cut) })
        })
        .collect()
}

fn allowed(c: char) -> bool {
    c.is_ascii_alphanumeric() || " ._:()/+[]=-".contains(c)
}

/// The letters outside ASCII that [`ci_eq`] takes for one in it.
fn folds_to_ascii(c: char) -> bool {
    matches!(c, '\u{17f}' | '\u{131}' | '\u{130}' | '\u{212a}')
}

/// Python `_label(text, limit)` on a string.
pub fn label_str(text: &str, limit: usize) -> String {
    let source = if text.is_empty() { "unspecified" } else { text };
    let mut chars: Vec<char> = source.chars().take(MAX_LABEL_INPUT_CHARS + 1).collect();
    if chars.len() > MAX_LABEL_INPUT_CHARS {
        // The cut may split a token: `198.51.100.140` cut to `198.51.100.` no longer matches the
        // address pattern and would be kept. Drop everything after the last whitespace, so only
        // whole tokens (each matched as in the uncut text) are examined.
        chars.truncate(MAX_LABEL_INPUT_CHARS);
        let keep = chars.iter().rposition(|c| py_space(*c)).map_or(0, |p| p + 1);
        chars.truncate(keep);
    }
    let chars: Vec<Ch> = chars.into_iter().map(|c| Ch { c, cut: false }).collect();
    let chars = substitute_all(&chars);
    // What is dropped may have kept an address or a `user:` value apart, so what is left is
    // examined again. First while the odd letters that spell a keyword are still there.
    let chars = substitute_user(&only(chars, |c| allowed(c) || folds_to_ascii(c)));
    // Nothing is dropped after this examination, so it sees what is shown.
    let kept: String = substitute_all(&only(chars, allowed)).into_iter().map(|x| x.c).collect();
    if kept.len() > limit {
        // ASCII only after filtering, so byte and char counts agree.
        let mut cut: String = kept.chars().take(limit.saturating_sub(1)).collect();
        cut.push('~');
        cut
    } else {
        kept
    }
}

/// Python `_label(value)` for a JSON member: falsy values (absent, null,
/// `false`, `0`, `""`, `[]`, `{}`) become `unspecified`; numbers and `true`
/// use Python `str()`. Non-empty arrays/objects are reduced to `unspecified`
/// (documented divergence: Python would sanitize their `repr`).
pub fn label(value: Option<&Value>) -> String {
    let text = match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(true)) => "True".to_owned(),
        Some(Value::Number(n)) => {
            let zero = n.as_i64() == Some(0) || n.as_f64() == Some(0.0);
            if zero { String::new() } else { n.to_string() }
        }
        _ => String::new(),
    };
    label_str(&text, DEFAULT_LABEL_CHARS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(s: &str) -> String {
        label_str(s, DEFAULT_LABEL_CHARS)
    }

    #[test]
    fn python_label_vectors() {
        // Expected values computed with brief._label semantics.
        assert_eq!(l("Integrity checksum changed."), "Integrity checksum changed.");
        assert_eq!(
            l("evil $(rm -rf /) user=exuser 192.0.2.139 <script>"),
            "evil (rm -rf /) user=[redacted] [addr] script"
        );
        assert_eq!(l("x::1"), "x[addr]");
        assert_eq!(l("at 12:34:56 ok"), "at [addr] ok");
        assert_eq!(l("fe80::1%eth0 seen"), "[addr]eth0 seen");
        assert_eq!(l("Rule 5710: sshd: Attempt"), "Rule 5710: sshd: Attempt");
        assert_eq!(l("1.2.3.4567"), "1.2.3.4567");
        assert_eq!(l("v1.2.3.4a"), "v1.2.3.4a");
        assert_eq!(l("ip=192.0.2.1."), "ip=[addr].");
        assert_eq!(l("LOGIN : alice bob"), "LOGIN=[redacted] bob");
        assert_eq!(l("username=bob"), "username=bob");
        assert_eq!(l("sudo_user=root"), "sudo_user=root");
        assert_eq!(l("account:\tadmin"), "account=[redacted]");
        assert_eq!(l("uid="), "uid=");
        assert_eq!(l(""), "unspecified");
        assert_eq!(l(&"a".repeat(60)), format!("{}~", "a".repeat(47)));
        assert_eq!(l("caf\u{e9} <b>"), "caf b");
        // Further vectors generated with an isolated copy of brief._label (python3 -I).
        for (input, expected) in [
            ("a:b:c:d", "[addr]"),
            ("::", "::"),
            ("dead:beef::1:2:3:4:5:6:7", "[addr][addr]"),
            ("abcd:ef01:2345", "[addr]"),
            ("12345:1:2", "12345[addr]"),
            ("1:2:3:4:5:6:7:8:9:10", "[addr][addr]"),
            ("1.2.3.4.5.6", "[addr].5.6"),
            ("x_1.2.3.4", "x_1.2.3.4"),
            // Python shows the address here: it drops the letter after looking. Not kept, for privacy.
            ("\u{e9}1.2.3.4", "[addr]"),
            ("1::\u{e9}", "[addr]"),
            ("user\u{3000}=\u{3000}x y", "user=[redacted] y"),
            ("user=\u{1c}x", "user=[redacted]"),
            ("a::b::c::d::e::f::g::h::i", "[addr][addr]g[addr]h[addr]i"),
        ] {
            assert_eq!(l(input), expected, "{input:?}");
        }
    }

    #[test]
    fn non_ascii_keyword_spellings_are_still_redacted() {
        assert_eq!(l("u\u{17f}er=exuser"), "uer=[redacted]");
        assert_eq!(l("U\u{17f}R: exuser"), "UR=[redacted]");
        assert_eq!(l("log\u{131}n=exuser"), "logn=[redacted]");
    }

    /// F2 (wave 6 qualify): the input cap cut an address in two before the patterns ran, so the
    /// cut-off prefix survived (`198.51.100.` from `198.51.100.140`) when enough dropped characters
    /// came first for it to reach the output.
    #[test]
    fn the_input_cap_never_splits_an_address_or_value_into_the_output() {
        let pad = "<".repeat(MAX_LABEL_INPUT_CHARS - 12);
        for tail in ["198.51.100.140 x", "198.51.100.14 x", "2001:db8:0:1:2:3:4:5 x", "x user=alice-and-bob"] {
            for cut in 0..tail.len() {
                let s = format!("{pad}{tail}");
                let shifted = format!("{}{s}", "<".repeat(cut));
                let out = l(&shifted);
                for leaked in ["198.5", "51.10", "100.1", "2001:", "db8:", ":1:2", "alice", "lice-"] {
                    assert!(!out.contains(leaked), "{cut}: {out:?}");
                }
            }
        }
        // Under the cap nothing changes: the last token is examined as before.
        assert_eq!(l("ok 198.51.100.140"), "ok [addr]");
        let at_cap = format!("{}198.51.100.140", "<".repeat(MAX_LABEL_INPUT_CHARS - 14));
        assert_eq!(l(&at_cap), "[addr]");
        // Over the cap with no whitespace, nothing is examined.
        assert_eq!(l(&"9".repeat(MAX_LABEL_INPUT_CHARS + 5)), "");
    }

    /// Audit 15H: the patterns ran before the last step dropped the characters that had kept an
    /// address or a user name apart, so the label showed it.
    #[test]
    fn a_dropped_character_does_not_hide_an_address_or_a_user() {
        for (input, expected) in [
            ("192.0<.2.139", "[addr]"),
            ("192.0\u{200b}.2.139 seen", "[addr] seen"),
            ("198.51.100.\"7\"", "[addr]"),
            ("fe80\u{ad}::1", "[addr]"),
            (r#"{"user":"exuser","x":1}"#, "user=[redacted]"),
            ("user\"=\"exuser\" at", "user=[redacted] at"),
            // Shown as before: nothing to hide, or already hidden.
            ("\"ok\" 12 <b>", "ok 12 b"),
            ("user=exuser, 192.0.2.1!", "user=[redacted] [addr]"),
        ] {
            assert_eq!(l(input), expected, "{input:?}");
        }
    }

    /// Audit 15H, H1: letters outside ASCII were dropped after the last examination.
    #[test]
    fn a_dropped_letter_does_not_hide_an_address_or_a_user() {
        for (input, expected) in [
            ("192.0\u{e9}.2.139", "[addr]"),
            ("\u{e9}192.0.2.139", "[addr]"),
            ("192.0.2.139\u{e9}", "[addr]"),
            ("from\u{e9}192.0.2.139 ok", "from[addr] ok"),
            ("2001\u{e9}:db8\u{e9}:1", "[addr]"),
            ("\u{e9}fe80\u{e9}:\u{e9}:1", "[addr]"),
            ("user\u{e9}=alice", "user=[redacted]"),
            ("us\u{e9}er=alice", "user=[redacted]"),
            ("\u{e9}user=alice", "user=[redacted]"),
            // The four letters that spell a keyword are dropped too, and no later.
            ("192.0\u{17f}.2.139", "[addr]"),
            ("\u{131}192.0<.2.139", "[addr]"),
            ("\u{17f}user=alice", "user=[redacted]"),
            ("{\"u\u{17f}er\":\"alice\"}", "uer=[redacted]"),
            ("log\u{131}\u{e9}n\"=alice", "logn=[redacted]"),
        ] {
            assert_eq!(l(input), expected, "{input:?}");
        }
    }

    /// Audit 15H, H2: dropping what stood between two words joined them, so neither an address nor
    /// `user` began a word any more.
    #[test]
    fn words_joined_by_a_drop_stay_two_words() {
        for (input, expected) in [
            (r#"{"x":1,"user":"exuser"}"#, "x:1user=[redacted]"),
            ("host,192.0<.2.139", "host[addr]"),
            ("src=192.0<.2.139,dst=198.51<.100.7", "src=[addr]dst=[addr]"),
            ("foo\n\"user\":\"alice\"", "foouser=[redacted]"),
            ("from\t192.0<.2.139", "from[addr]"),
            ("foo\r\n\"uid\";:'alice'", "foouid=[redacted]"),
            ("host;fe80<::1", "host[addr]"),
            // The dropped character may stand between digits.
            ("192.0<.2.139,443", "[addr]443"),
            ("192.0<.2.1,443 ok", "[addr]443 ok"),
            ("80,192.0<.2.139", "80[addr]"),
            ("1234,192.0<.2.139", "1234[addr]"),
            ("fe80<::1,23456", "[addr]23456"),
            // Or a second one may start within the first.
            ("192.0<.2.1,10.0<.0.7 ok", "[addr] ok"),
            ("{\"user\":\"x\",\"uid\": \"alice\"}", "user=[redacted]"),
            ("{\n\t\"user\": \"x\",\n\t\"login\": \"alice\",\n\t\"n\": 5\n}", "user=[redacted] 5"),
            // Shown as before: nothing to hide.
            ("don't panic, it's \"fine\"", "dont panic its fine"),
            (r#"{"code":22,"name":"ok"}"#, "code:22name:ok"),
            ("a\tb\nc", "abc"),
            ("\"v1.2.3.4a\", superuser", "v1.2.3.4a superuser"),
            (r#"{"username":"shown"}"#, "username:shown"),
        ] {
            assert_eq!(l(input), expected, "{input:?}");
        }
    }

    /// The work is linear in the (bounded) input, also where every match could hold another.
    #[test]
    fn a_label_of_nothing_but_keywords_is_bounded() {
        for unit in ["'user:", "'user: ", "\"user\"\t:", "1,", ":,", "1.'", "\u{e9}user="] {
            let s = unit.repeat(MAX_LABEL_INPUT_CHARS / unit.chars().count());
            let chars: Vec<Ch> = s.chars().map(|c| Ch { c, cut: true }).collect();
            let calls = std::cell::Cell::new(0);
            let counted = |s: &[Ch], i: usize| {
                let found = match_user(s, i);
                calls.set(calls.get() + found.map_or(1, |(_, end)| end - i));
                found
            };
            substitute(&chars, counted, "=[redacted]");
            assert!(calls.get() <= 10 * chars.len(), "{unit:?}: {}", calls.get());
            assert!(l(&s).len() <= DEFAULT_LABEL_CHARS);
        }
    }

    #[test]
    fn json_member_labels_follow_python_truthiness() {
        use spud_proto::strict::{Limits, parse};
        let v = |t: &str| parse(t.as_bytes(), &Limits::default()).unwrap();
        assert_eq!(label(None), "unspecified");
        assert_eq!(label(Some(&v("null"))), "unspecified");
        assert_eq!(label(Some(&v("0"))), "unspecified");
        assert_eq!(label(Some(&v("0.0"))), "unspecified");
        assert_eq!(label(Some(&v("false"))), "unspecified");
        assert_eq!(label(Some(&v("true"))), "True");
        assert_eq!(label(Some(&v("12"))), "12");
        assert_eq!(label(Some(&v("1.5"))), "1.5");
        assert_eq!(label(Some(&v("[1]"))), "unspecified");
    }

    proptest::proptest! {
        #[test]
        fn labels_are_bounded_ascii_and_never_panic(s in "\\PC{0,300}") {
            let out = l(&s);
            proptest::prop_assert!(out.is_ascii());
            proptest::prop_assert!(out.len() <= DEFAULT_LABEL_CHARS);
            proptest::prop_assert!(out.chars().all(allowed) || out.ends_with('~'));
        }

        /// What is shown has nothing left in it that the patterns would find.
        #[test]
        fn a_label_read_again_is_the_same(s in "([a-f0-9.:]{1,4}|user|uid|[ ,;<\"'\t\n=:\u{e9}\u{17f}]){0,40}") {
            let out = label_str(&s, MAX_LABEL_INPUT_CHARS);
            let chars: Vec<Ch> = out.chars().map(|c| Ch { c, cut: false }).collect();
            let again: String = substitute_all(&chars).into_iter().map(|x| x.c).collect();
            proptest::prop_assert_eq!(again, out, "{:?}", s);
        }

        #[test]
        fn dropped_characters_never_show_an_address_or_a_user(
            junk in proptest::collection::vec("[,;<\"'\t\n\r{}\u{e9}\u{17f}\u{130}\u{200b}]{0,2}", 11),
            pre in "[a-z0-9]{0,4}[,;\"'\t\n\u{e9}]", post in "([,;\"'\t\n\u{e9}][a-z0-9]{0,4})?",
        ) {
            let spread = |secret: &str| -> String {
                secret.chars().zip(junk.iter()).map(|(c, j)| format!("{c}{j}")).collect()
            };
            let out = l(&format!("{pre}{}{post}", spread("192.0.2.139")));
            proptest::prop_assert!(!out.contains("192.0.2.139"), "{}", out);
            let out = l(&format!("{pre}{}{post}", spread("user:zzyzx")));
            proptest::prop_assert!(!out.contains("zzyzx"), "{}", out);
        }

        #[test]
        fn dotted_quads_never_survive(a in 0u16..1000, b in 0u16..1000, c in 0u16..1000, d in 0u16..1000,
                                      pre in "[ (,;]{0,2}", post in "[ ),;]{0,2}") {
            let s = format!("{pre}{a}.{b}.{c}.{d}{post}");
            let out = l(&s);
            let quad = format!("{a}.{b}.{c}.{d}");
            proptest::prop_assert!(!out.contains(&quad), "{} -> {}", s, out);
        }

        #[test]
        fn user_values_never_survive(kw in "(?i)(user|usr|uid|account|login)", sep in "[ \t]{0,2}[=:][ \t]{0,2}",
                                     val in "[a-z]{3,12}") {
            let s = format!("x {kw}{sep}{val}");
            let out = l(&s);
            proptest::prop_assert!(!out.contains(&val) || kw.to_ascii_lowercase().contains(&val), "{} -> {}", s, out);
        }
    }
}
