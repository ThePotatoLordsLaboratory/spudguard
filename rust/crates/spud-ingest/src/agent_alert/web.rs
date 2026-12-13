//! Web server access lines in the common and combined log formats (Apache httpd `%h %l %u
//! %t "%r" %>s %b`, nginx `$remote_addr - $remote_user [$time_local] "$request" $status
//! $body_bytes_sent ...`).
//!
//! Fields, under the names the web rules read: `srcip` (the client address, only when it is
//! an IP literal), `protocol` (the request method), `url` (the request target) and `id` (the
//! three-digit status). A request line that is not `METHOD target[ version]` (for example
//! bytes a scanner sent to an HTTP port) yields no `protocol` and `url`. The target may hold
//! spaces: servers have accepted and served such a request, so they must not hide it.

/// The decoded fields of an access line, or `None` when the line is not one.
///
/// `complete` is false for a line the agent cut to its size budget: then the line is
/// decoded as far as it reaches, and a field that runs into the cut is left out.
pub(crate) fn access(line: &str, complete: bool) -> Option<Vec<(&'static str, String)>> {
    let (host, rest) = line.split_once(' ')?;
    let (_ident, rest) = rest.split_once(' ')?;
    // The user name is whatever a client sent in its sign-in header: the server escapes a quote
    // in it but not brackets or spaces. So the time is found from the first `] "` (an unescaped
    // quote), not from the first ` [` (review F4 sweep: a name with ` [` hid the line).
    let close = rest.find("] \"")?;
    let open = close.checked_sub(STAMP_LEN + 2)?;
    if rest.get(open..open + 2) != Some(" [") {
        return None;
    }
    let stamp = rest.get(open + 2..close)?;
    let rest = rest.get(close + 3..)?;
    if !time_local(stamp) {
        return None;
    }
    let mut fields = Vec::new();
    if super::syslog::is_ip(host) {
        fields.push(("srcip", host.to_owned()));
    }
    let Some((request, rest)) = quoted(rest) else {
        // The cut fell inside the request line: keep the method only.
        if !complete && let Some((method, _)) = rest.split_once(' ').filter(|(m, _)| is_method(m)) {
            fields.push(("protocol", method.to_owned()));
            return Some(fields);
        }
        return None;
    };
    let rest = rest.strip_prefix(' ')?;
    let status = rest.get(..3)?;
    if !status.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let after = rest.get(3..)?;
    let after_ok = after.is_empty() && !complete
        || after.strip_prefix(' ').is_some_and(|b| {
            let n = b.bytes().take_while(u8::is_ascii_digit).count();
            let tail = if b.starts_with('-') { b.get(1..) } else { (n > 0).then(|| b.get(n..)).flatten() };
            tail.is_some_and(|t| t.is_empty() || t.starts_with(' '))
        });
    if !after_ok {
        return None;
    }
    if let Some((method, target)) = request_line(request) {
        fields.push(("protocol", method.to_owned()));
        fields.push(("url", target.to_owned()));
    }
    fields.push(("id", status.to_owned()));
    Some(fields)
}

/// The method and target of `METHOD target[ HTTP/version]`, with any number of spaces between
/// them. A target that holds a space itself must look like one (a path or a web address). Only
/// a version is taken off: other text after ` HTTP/` is the client's, and stays in the target.
fn request_line(request: &str) -> Option<(&str, &str)> {
    let (method, rest) = request.split_once(' ')?;
    let rest = rest.trim_end_matches(' ');
    let target = rest.rsplit_once(" HTTP/").filter(|(_, v)| is_version(v)).map_or(rest, |(t, _)| t);
    let target = target.trim_matches(' ');
    let plain = !target.contains(' ') || ["/", "http://", "https://"].iter().any(|p| target.starts_with(p));
    (is_method(method) && !target.is_empty() && plain).then_some((method, target))
}

/// The version after `HTTP/`: a digit, then digits and dots.
fn is_version(v: &str) -> bool {
    (1..=8).contains(&v.len())
        && v.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// Length of `dd/Mon/yyyy:HH:MM:SS +zzzz`.
const STAMP_LEN: usize = 26;

/// `dd/Mon/yyyy:HH:MM:SS +zzzz`.
fn time_local(s: &str) -> bool {
    let b = s.as_bytes();
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    b.len() == 26
        && [0, 1, 7, 8, 9, 10, 12, 13, 15, 16, 18, 19, 22, 23, 24, 25].iter().all(|i| digit(*i))
        && b.get(2) == Some(&b'/')
        && b.get(6) == Some(&b'/')
        && [11usize, 14, 17].iter().all(|i| b.get(*i) == Some(&b':'))
        && b.get(20) == Some(&b' ')
        && matches!(b.get(21), Some(b'+' | b'-'))
}

/// An HTTP method token: 1 to 16 upper-case letters.
fn is_method(m: &str) -> bool {
    (1..=16).contains(&m.len()) && m.bytes().all(|b| b.is_ascii_uppercase())
}

/// The text up to the closing quote (backslash escapes skipped), and the rest after it.
fn quoted(s: &str) -> Option<(&str, &str)> {
    let mut escaped = false;
    for (i, b) in s.bytes().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => return Some((s.get(..i)?, s.get(i + 1..)?)),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(line: &str, complete: bool) -> Option<Vec<(&'static str, String)>> {
        access(line, complete)
    }

    fn own(v: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
        v.iter().map(|(k, s)| (*k, (*s).to_owned())).collect()
    }

    #[test]
    fn combined_and_common_lines() {
        let line = r#"192.0.2.10 - - [01/Nov/2026:10:00:00 +0000] "GET /a?b=\"c\" HTTP/1.1" 404 12 "-" "agent1""#;
        assert_eq!(f(line, true), Some(own(&[("srcip", "192.0.2.10"), ("protocol", "GET"), ("url", r#"/a?b=\"c\""#), ("id", "404")])));
        let line = r#"2001:db8::1 - user1 [01/Nov/2026:10:00:00 -0500] "POST /x HTTP/2.0" 200 -"#;
        assert_eq!(f(line, true), Some(own(&[("srcip", "2001:db8::1"), ("protocol", "POST"), ("url", "/x"), ("id", "200")])));
        let line = r#"192.0.2.10 - - [01/Nov/2026:10:00:00 +0000] "\x16\x03\x01" 400 157 "-" "-""#;
        assert_eq!(f(line, true), Some(own(&[("srcip", "192.0.2.10"), ("id", "400")])));
        let line = r#"host1 - - [01/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1"#;
        assert_eq!(f(line, true), Some(own(&[("protocol", "GET"), ("url", "/"), ("id", "200")])));
    }

    /// Review F4 sweep: the user name (`%u`, `$remote_user`) is whatever a client sent in its
    /// sign-in header. Quotes in it are escaped by the server; brackets and spaces are not.
    #[test]
    fn a_chosen_user_name_neither_hides_nor_sets_fields() {
        let line = r#"192.0.2.10 - a [b] c [01/Nov/2026:10:00:00 +0000] "GET /admin HTTP/1.1" 401 12"#;
        assert_eq!(f(line, true), Some(own(&[("srcip", "192.0.2.10"), ("protocol", "GET"), ("url", "/admin"), ("id", "401")])));
        let line = r#"192.0.2.10 - a [01/Nov/2026:10:00:00 +0000] \"GET /x HTTP/1.1\" 200 1 [01/Nov/2026:10:00:00 +0000] "GET /admin HTTP/1.1" 401 12"#;
        assert_eq!(f(line, true), Some(own(&[("srcip", "192.0.2.10"), ("protocol", "GET"), ("url", "/admin"), ("id", "401")])));
    }

    /// Wave 15J: extra spaces in a request some servers accept and serve do not hide its target.
    #[test]
    fn spaces_in_a_request_do_not_hide_the_target() {
        for (request, want) in [
            ("GET /.ssh/id_rsa?x= y HTTP/1.1", "/.ssh/id_rsa?x= y"),
            ("GET  /.ssh/id_rsa  HTTP/1.1 ", "/.ssh/id_rsa"),
            ("GET /.ssh/id_rsa x", "/.ssh/id_rsa x"),
            ("GET /a HTTP/1.1 b HTTP/1.1", "/a HTTP/1.1 b"),
            ("GET http://example.test/a b HTTP/1.1", "http://example.test/a b"),
            ("GET /a b HTTP/1.1", "/a b"),
            ("GET /a HTTP/2", "/a"),
            // Wave 15J pass 2: only a version is taken off, never a chosen path after ` HTTP/`.
            ("GET /ok?x= HTTP/../../etc/passwd", "/ok?x= HTTP/../../etc/passwd"),
            ("GET /ok?x= HTTP/../../etc/passwd HTTP/1.1", "/ok?x= HTTP/../../etc/passwd"),
            ("GET /ok?x= HTTP/1/../../etc", "/ok?x= HTTP/1/../../etc"),
            ("GET /ok?x= HTTP/.1", "/ok?x= HTTP/.1"),
            ("GET /ok?x= HTTP/111111111", "/ok?x= HTTP/111111111"),
            ("GET /ok?x= HTTP/", "/ok?x= HTTP/"),
        ] {
            let line = format!(r#"192.0.2.10 - - [01/Nov/2026:10:00:00 +0000] "{request}" 200 12"#);
            let want = own(&[("srcip", "192.0.2.10"), ("protocol", "GET"), ("url", want), ("id", "200")]);
            assert_eq!(f(&line, true), Some(want), "{request}");
        }
        for request in ["SSH some text", "GET ", "GET  HTTP/1.1", "get /a b HTTP/1.1"] {
            let line = format!(r#"192.0.2.10 - - [01/Nov/2026:10:00:00 +0000] "{request}" 400 12"#);
            assert_eq!(f(&line, true), Some(own(&[("srcip", "192.0.2.10"), ("id", "400")])), "{request}");
        }
    }

    #[test]
    fn other_lines_and_cuts() {
        for line in ["", "a b c", r#"192.0.2.10 - - [01/Nov/2026:10:00:00] "GET / HTTP/1.1" 200 1"#, r#"192.0.2.10 - - [01/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 2000 1"#] {
            assert_eq!(f(line, true), None, "{line}");
        }
        let cut = r#"192.0.2.10 - - [01/Nov/2026:10:00:00 +0000] "GET /aaaa"#;
        assert_eq!(f(cut, true), None);
        assert_eq!(f(cut, false), Some(own(&[("srcip", "192.0.2.10"), ("protocol", "GET")])));
    }
}
