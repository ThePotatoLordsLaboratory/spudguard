//! Decoders for syslog-style program messages (OpenSSH, PAM `pam_unix`, sudo, su,
//! `unix_chkpwd`, the kernel's UFW lines), written from the programs' own log formats.
//!
//! Every function here parses untrusted text: no regex, no recursion, every search is a
//! linear scan of input that the caller has already bounded. A field is produced only when
//! the line holds it in the documented position; a value that does not look like what the
//! position names (an address that is not an IP literal, a port that is not 1-5 digits) is
//! left out rather than guessed.

/// One decoded message: the decoder family and its fields, in the names the rules read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Decoded {
    pub(crate) name: &'static str,
    pub(crate) fields: Vec<(&'static str, String)>,
}

impl Decoded {
    fn new(name: &'static str) -> Self {
        Decoded { name, fields: Vec::new() }
    }

    fn put(&mut self, key: &'static str, value: &str) {
        if !value.is_empty() && !self.fields.iter().any(|(k, _)| *k == key) {
            self.fields.push((key, value.to_owned()));
        }
    }
}

/// The longest program name accepted from a syslog header.
const MAX_PROGRAM: usize = 64;
/// The longest host name accepted from a syslog header.
const MAX_HOST: usize = 255;

/// The decoder family for `program`'s `message`, or `None` when no decoder here applies.
/// `kernel` is only decoded from tailed files (the journal reader never selects it).
/// `complete` is false for a message the agent cut to its size budget.
pub(crate) fn decode(program: &str, message: &str, kernel: bool, complete: bool) -> Option<Decoded> {
    if message.starts_with("pam_unix(") {
        return Some(pam(message, complete));
    }
    match program {
        "sshd" | "sshd-session" => Some(sshd(message, complete)),
        "sudo" => Some(sudo(message, complete)),
        "su" => Some(su(message)),
        "unix_chkpwd" => Some(unix_chkpwd(message)),
        "systemd-logind" => logind(message),
        "kernel" if kernel => Some(kernel_ufw(message)),
        _ => None,
    }
}

/// A syslog header as written in a tailed file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header<'a> {
    pub(crate) timestamp: &'a str,
    pub(crate) hostname: &'a str,
    pub(crate) program: &'a str,
    pub(crate) message: &'a str,
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Split `Mmm dd HH:MM:SS host program[pid]: message` (day space- or zero-padded) or
/// `<RFC 3339 time> host program[pid]: message`; the `[pid]` part is optional.
pub(crate) fn header(line: &str) -> Option<Header<'_>> {
    let (timestamp, rest) = if line.get(..3).is_some_and(|m| MONTHS.contains(&m)) {
        let stamp = line.get(..15)?;
        let b = stamp.as_bytes();
        let day_ok = matches!(b.get(4), Some(b' ' | b'0'..=b'3')) && b.get(5).is_some_and(u8::is_ascii_digit);
        let time_ok = [7usize, 8, 10, 11, 13, 14].iter().all(|i| b.get(*i).is_some_and(u8::is_ascii_digit))
            && b.get(9) == Some(&b':')
            && b.get(12) == Some(&b':');
        if b.get(3) != Some(&b' ') || b.get(6) != Some(&b' ') || !day_ok || !time_ok {
            return None;
        }
        (stamp, line.get(15..)?.strip_prefix(' ')?)
    } else {
        let (stamp, rest) = line.split_once(' ')?;
        if stamp.len() > 40
            || !stamp.as_bytes().first().is_some_and(u8::is_ascii_digit)
            || !matches!(crate::isotime::fromisoformat(&stamp.replace('Z', "+00:00")), Some(dt) if dt.timestamp().is_some())
        {
            return None;
        }
        (stamp, rest)
    };
    let (hostname, rest) = rest.split_once(' ')?;
    if hostname.is_empty() || hostname.len() > MAX_HOST {
        return None;
    }
    let (program, message) = tag(rest)?;
    Some(Header { timestamp, hostname, program, message })
}

/// `program[pid]: message` or `program: message`.
fn tag(rest: &str) -> Option<(&str, &str)> {
    let end = rest.find(['[', ':', ' '])?;
    let program = rest.get(..end)?;
    if program.is_empty() || program.len() > MAX_PROGRAM {
        return None;
    }
    let after = rest.get(end..)?;
    let after = match after.strip_prefix('[') {
        Some(pid) => {
            let n = pid.bytes().take_while(u8::is_ascii_digit).count();
            if !(1..=10).contains(&n) {
                return None;
            }
            pid.get(n..)?.strip_prefix(']')?
        }
        None => after,
    };
    Some((program, after.strip_prefix(": ")?))
}

/// An IP literal the manager's intake accepts (no zone index).
pub(crate) fn is_ip(text: &str) -> bool {
    // Length first: a caller may pass a long tail of the line, and this keeps the check O(1) on it.
    text.len() <= 64 && !text.contains('%') && crate::netaddr::normalize_ip(text).is_some()
}

/// A decimal TCP/UDP port.
pub(crate) fn is_port(text: &str) -> bool {
    (1..=5).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit()) && text.parse::<u32>().is_ok_and(|p| p <= 65535)
}

/// `<ip> port <port>` at the start of `text`; returns the rest after the port.
fn ip_port(text: &str) -> Option<(&str, &str, &str)> {
    let (ip, rest) = text.split_once(' ')?;
    let rest = rest.strip_prefix("port ")?;
    let n = rest.bytes().take_while(u8::is_ascii_digit).count();
    let port = rest.get(..n)?;
    (is_ip(ip) && is_port(port)).then_some((ip, port, rest.get(n..)?))
}

fn put_ip_port(d: &mut Decoded, text: &str) {
    if let Some((ip, port, _)) = ip_port(text) {
        d.put("srcip", ip);
        d.put("srcport", port);
    }
}

/// What sshd writes after `<user> from <host>` in the line [`user_from`] reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tail {
    /// ` port <port>` and nothing after it (`Invalid user`); older sshd wrote no port, so the
    /// host may also end the text.
    End,
    /// ` port <port> ssh2` and nothing after it (`Accepted`/`Failed` for a method that records no
    /// detail, `error: maximum authentication attempts exceeded`).
    Ssh2,
    /// ` port <port> ssh2`, then optionally `: <detail>` (`Accepted`/`Failed` publickey or
    /// hostbased: the key, and for a certificate its key id, which its maker chose).
    Ssh2Detail,
    /// No port: the host ends the text (`User <user> from <host>`, cut before ` not allowed`).
    NoPort,
}

/// One way of reading `<user> from <host>[ port <port>...]`: the user, the host when it is an IP
/// literal, and the port when it is a valid one.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Reading<'a> {
    user: &'a str,
    ip: Option<&'a str>,
    port: Option<&'a str>,
}

/// The reading of `text` that takes `rest` (the text after one ` from `) as the peer part, when
/// `rest` has exactly the shape `tail` names. The host is one word of any kind (sshd writes a
/// name under `UseDNS yes`, and a zone index for a link-local peer), so a real peer that is not
/// an IP literal still counts as a reading: it then gives no address rather than leaving the
/// field to a chosen ` from <ip>` earlier in the line. The port is any run of digits; one out of
/// range is not given.
fn reading<'a>(user: &'a str, rest: &'a str, tail: Tail) -> Option<Reading<'a>> {
    let (host, after) = rest.split_once(' ').unwrap_or((rest, ""));
    if host.is_empty() {
        return None;
    }
    let ip = is_ip(host).then_some(host);
    if after.is_empty() {
        // Only the port-less forms may end at the host.
        return matches!(tail, Tail::End | Tail::NoPort).then_some(Reading { user, ip, port: None });
    }
    if tail == Tail::NoPort {
        return None;
    }
    let digits = after.strip_prefix("port ")?;
    let n = digits.bytes().take_while(u8::is_ascii_digit).count();
    if n == 0 {
        return None;
    }
    let (port, after) = (digits.get(..n)?, digits.get(n..)?);
    let fits = match tail {
        Tail::End => after.is_empty(),
        Tail::Ssh2 => after == " ssh2",
        Tail::Ssh2Detail => after == " ssh2" || after.starts_with(" ssh2: "),
        Tail::NoPort => false,
    };
    fits.then_some(Reading { user, ip, port: is_port(port).then_some(port) })
}

/// The readings of one line, kept in fixed space however many ` from ` it holds.
enum Readings<'a> {
    Zero,
    One(Reading<'a>),
    Many { ip: Agreed<'a>, port: Agreed<'a> },
}

impl<'a> Readings<'a> {
    fn see(&mut self, r: Reading<'a>) {
        *self = match *self {
            Readings::Zero => Readings::One(r),
            Readings::One(first) => {
                let (mut ip, mut port) = (Agreed::Unread, Agreed::Unread);
                for x in [first, r] {
                    ip.see(x.ip);
                    port.see(x.port);
                }
                Readings::Many { ip, port }
            }
            Readings::Many { mut ip, mut port } => {
                ip.see(r.ip);
                port.see(r.port);
                Readings::Many { ip, port }
            }
        };
    }
}

/// `<user> from <host>[ port <port>...]`. The user is chosen by whoever signs in (it may hold
/// spaces and further ` from <ip> port <port>` text), and so is a certificate's key id in a
/// publickey detail, which comes after the real peer. So the line is not split at the first or
/// the last ` from `: every ` from ` is tried, and a reading counts only when what follows it
/// has exactly the shape `tail` names, whatever the host word is. sshd's own peer part always
/// has that shape, so it is always one of the readings.
///
/// One reading gives the user, address and port, and only when its host is an IP literal (a
/// peer named by host name or zone index gives nothing). When several readings fit (chosen text
/// imitates the peer part), the user is left out, and the address is given only if every
/// reading has the same IP literal, the port only if they also all have the same valid port.
/// So chosen text can hide a value at most, never replace it; a line no reading fits gives
/// nothing.
fn user_from(d: &mut Decoded, text: &str, user_key: &'static str, tail: Tail) {
    let mut readings = Readings::Zero;
    for (at, _) in text.match_indices(" from ") {
        if let (Some(user), Some(rest)) = (text.get(..at), text.get(at + 6..))
            && let Some(r) = reading(user, rest, tail)
        {
            readings.see(r);
        }
    }
    match readings {
        Readings::Zero => {}
        Readings::One(Reading { user, ip: Some(ip), port }) => {
            d.put(user_key, user);
            d.put("srcip", ip);
            if let Some(port) = port {
                d.put("srcport", port);
            }
        }
        Readings::One(Reading { ip: None, .. }) => {}
        Readings::Many { ip: Agreed::One(Some(ip)), port } => {
            d.put("srcip", ip);
            if let Agreed::One(Some(port)) = port {
                d.put("srcport", port);
            }
        }
        Readings::Many { .. } => {}
    }
}

/// The tail of an `Accepted`/`Failed` line for `method`. Only publickey and hostbased record a
/// detail after `ssh2`; `password`, `keyboard-interactive` and `none` never do, so for them a
/// `: ` after `ssh2` is text inside the user name, not a detail.
fn auth_tail(method: &str) -> Tail {
    if matches!(method, "password" | "none" | "keyboard-interactive") || method.starts_with("keyboard-interactive/") {
        Tail::Ssh2
    } else {
        Tail::Ssh2Detail
    }
}

/// OpenSSH server messages (`sshd`, and `sshd-session` since OpenSSH 9.8).
fn sshd(message: &str, complete: bool) -> Decoded {
    let mut d = Decoded::new("sshd");
    let text = message.strip_suffix(" [preauth]").unwrap_or(message);
    // Lines that name the peer before anything a client chose.
    if let Some(rest) = [
        "Received disconnect from ",
        "Unable to negotiate with ",
        "Timeout before authentication for ",
        "Did not receive identification string from ",
        "banner exchange: Connection from ",
    ]
    .iter()
    .find_map(|p| text.strip_prefix(p))
    {
        put_ip_port(&mut d, rest);
        return d;
    }
    if let Some(rest) = text.strip_prefix("PAM ") {
        // `PAM <n> more authentication failure[s]; logname= uid= euid= tty= ruser= rhost=<h>[  user=<u>]`
        if let Some((_, pairs)) = rest.split_once("; ") {
            auth_pairs(&mut d, pairs, true, complete);
        }
        return d;
    }
    // In every other line the peer comes after a user name, or may: the disconnect lines
    // (`Disconnected from`, `Connection closed by`, `Connection reset by`) carry a user prefix or
    // none, and are held to `complete` too. A line that was cut may have lost sshd's own peer part,
    // and what is left to read may be the name's imitation of one, so a cut line gives nothing
    // (Wave 19E: `Invalid user a from <chosen ip> port 1`, cut before the rest).
    if !complete {
        return d;
    }
    if let Some(rest) = text.strip_prefix("Accepted ").or_else(|| text.strip_prefix("Failed ")) {
        // `<method> for [invalid user ]<user> from <ip> port <port> <protocol>[: <key>]`
        let Some((method, rest)) = rest.split_once(" for ") else { return d };
        let tail = auth_tail(method);
        match rest.strip_prefix("invalid user ") {
            Some(rest) => user_from(&mut d, rest, "srcuser", tail),
            None => user_from(&mut d, rest, "dstuser", tail),
        }
    } else if let Some(rest) = text.strip_prefix("Invalid user ") {
        user_from(&mut d, rest, "srcuser", Tail::End);
    } else if let Some(rest) = text.strip_prefix("User ") {
        // `User <user> from <ip> not allowed because <reason>`: the user is chosen by whoever
        // signs in and may itself hold ` not allowed because `; sshd's own reason never does,
        // so the text is cut at the last one.
        if let Some(at) = rest.rfind(" not allowed because ") {
            user_from(&mut d, rest.get(..at).unwrap_or(""), "dstuser", Tail::NoPort);
        }
    } else if let Some(rest) = ["Disconnected from ", "Connection closed by ", "Connection reset by "]
        .iter()
        .find_map(|p| text.strip_prefix(p))
    {
        // `[authenticating user |invalid user |user ]<user> <ip> port <port>` or `<ip> port <port>`
        peer(&mut d, rest);
    } else if let Some(rest) = text.strip_prefix("error: maximum authentication attempts exceeded for ") {
        match rest.strip_prefix("invalid user ") {
            Some(rest) => user_from(&mut d, rest, "srcuser", Tail::Ssh2),
            None => user_from(&mut d, rest, "dstuser", Tail::Ssh2),
        }
    }
    d
}

/// The peer part of a disconnect line.
fn peer(d: &mut Decoded, rest: &str) {
    let (user_key, rest) = if let Some(r) = rest.strip_prefix("authenticating user ") {
        (Some("dstuser"), r)
    } else if let Some(r) = rest.strip_prefix("invalid user ") {
        (Some("srcuser"), r)
    } else if let Some(r) = rest.strip_prefix("user ") {
        (Some("dstuser"), r)
    } else {
        (None, rest)
    };
    let Some(at) = rest.rfind(" port ") else { return };
    let head = rest.get(..at).unwrap_or("");
    let (user, ip) = match user_key {
        Some(_) => match head.rsplit_once(' ') {
            Some((user, ip)) => (user, ip),
            None => return,
        },
        None => ("", head),
    };
    // The port ends the text (` [preauth]` is already cut): text after it means the ` port `
    // found was inside chosen text, not sshd's own peer part.
    let Some((ip, port, "")) = ip_port(rest.get(at.saturating_sub(ip.len())..).unwrap_or("")) else { return };
    if let Some(key) = user_key {
        d.put(key, user);
    }
    d.put("srcip", ip);
    d.put("srcport", port);
}

/// The pairs of a PAM authentication-failure line, in the fixed order `pam_unix` writes them:
/// `logname= uid= euid= tty= ruser= rhost=`, then (when PAM knows the account) `  user=<name>`
/// to the end of the line. The account name is chosen by whoever signs in and may hold spaces
/// and further `key=` text, so it is split off at the first ` user=` and taken whole; the pairs
/// before it are read in order, each at most once (review F4: the first `rhost=` used to be
/// taken from anywhere in the line).
///
/// `sshd` says the line is OpenSSH's, which never sets `ruser`. Other services may set it to the
/// name the client gave (FTP servers do), so there `rhost=` inside `ruser` would come before the
/// real one: the address is given only when every `rhost=` of the line has the same value. A
/// line that was cut (`complete` false) may have lost the real one, so there it is never given.
fn auth_pairs(d: &mut Decoded, pairs: &str, sshd: bool, complete: bool) {
    const ORDER: [&str; 6] = ["logname", "uid", "euid", "tty", "ruser", "rhost"];
    let (head, user) = match pairs.find(" user=") {
        Some(at) => (pairs.get(..at).unwrap_or(""), pairs.get(at + 6..)),
        None => (pairs, None),
    };
    let mut next = 0;
    for pair in head.split(' ').filter(|p| !p.is_empty()).take(ORDER.len()) {
        let Some((key, value)) = pair.split_once('=') else { break };
        let Some(at) = ORDER.iter().skip(next).position(|k| *k == key) else { break };
        next += at + 1;
        match key {
            "uid" | "euid" if value.bytes().all(|b| b.is_ascii_digit()) && value.len() <= 10 => d.put(key_name(key), value),
            "tty" => d.put("tty", value),
            "ruser" => d.put("srcuser", value),
            "rhost" if sshd && is_ip(value) => d.put("srcip", value),
            _ => {}
        }
    }
    if !sshd && complete {
        let mut hosts = pairs.split(" rhost=").skip(1).map(|t| t.split(' ').next().unwrap_or(""));
        if let Some(host) = hosts.next()
            && is_ip(host)
            && hosts.all(|h| h == host)
        {
            d.put("srcip", host);
        }
    }
    if let Some(user) = user {
        d.put("dstuser", user);
    }
}

fn key_name(key: &str) -> &'static str {
    if key == "uid" { "uid" } else { "euid" }
}

/// `pam_unix(<service>:<type>): <text>` from any program.
fn pam(message: &str, complete: bool) -> Decoded {
    let mut d = Decoded::new("pam");
    let Some((_, text)) = message.split_once("): ") else { return d };
    if let Some(rest) = text.strip_prefix("session opened for user ") {
        // `<user>(uid=<n>) by <by>(uid=<m>)`; older PAM: `<user> by <by>(uid=<m>)`.
        let Some(at) = rest.rfind(" by ") else { return d };
        let (user, by) = (rest.get(..at).unwrap_or(""), rest.get(at + 4..).unwrap_or(""));
        let user = match user.rfind("(uid=") {
            Some(i) if user.ends_with(')') => user.get(..i).unwrap_or(""),
            _ => user,
        };
        let Some(i) = by.rfind("(uid=") else { return d };
        let uid = by.get(i + 5..).and_then(|u| u.strip_suffix(')')).unwrap_or("");
        if !(1..=10).contains(&uid.len()) || !uid.bytes().all(|b| b.is_ascii_digit()) {
            return d;
        }
        d.put("dstuser", user);
        d.put("srcuser", by.get(..i).unwrap_or(""));
        d.put("uid", uid);
    } else if let Some(user) = text.strip_prefix("session closed for user ") {
        d.put("dstuser", user);
    } else if let Some(pairs) = text.strip_prefix("authentication failure; ") {
        auth_pairs(&mut d, pairs, message.starts_with("pam_unix(sshd:"), complete);
    } else if let Some(user) = text.strip_prefix("password changed for ") {
        d.put("dstuser", user);
    }
    d
}

/// The most ` ; `-separated items of a sudo line that are read. A line with more cannot be
/// read with certainty and gives only the invoking account and the `sudo_ambiguous` member.
const MAX_SUDO_ITEMS: usize = 64;

/// The keys sudo writes, in the fixed order it writes them. `PWD`, `CHROOT`, `ENV` and `COMMAND`
/// hold text the user chooses (a folder name, a chroot, the variables and the command line);
/// the others come from sudo itself, the system's account and group lists, or the terminal.
const SUDO_KEYS: [&str; 9] = ["HOST=", "TTY=", "CHROOT=", "PWD=", "USER=", "GROUP=", "TSID=", "ENV=", "COMMAND="];

/// What all readings of a line agree on for one field.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Agreed<'a> {
    Unread,
    One(Option<&'a str>),
    Differs,
}

impl<'a> Agreed<'a> {
    fn see(&mut self, value: Option<&'a str>) {
        *self = match *self {
            Agreed::Unread => Agreed::One(value),
            Agreed::One(v) if v == value => Agreed::One(v),
            _ => Agreed::Differs,
        };
    }
}

/// sudo's `<user> : [<reason> ; ][HOST=<h> ; ][TTY=<tty> ; ][CHROOT=<dir> ; ]PWD=<dir> ;
/// USER=<runas> ; [GROUP=<g> ; ][TSID=<id> ; ][ENV=<vars> ; ]COMMAND=<cmd>`, in that fixed order.
///
/// sudo does not escape ` ; ` inside the working folder, the variables or the command, so the
/// line is not split from the left (review F4: a folder named `x ; USER=nobody` used to set
/// `dstuser`). Every way the items can be matched to the order above is tried; a field is given
/// only when every reading gives it the same value. A field the readings disagree on is left
/// out and named in `sudo_ambiguous` (comma-separated), so a forged line hides a value at
/// most, never replaces it. `COMMAND` runs to the end of the line; `GROUP`, `TSID`, `ENV` and
/// `HOST` are not given (no rule reads them).
///
/// sudo splits a long line (`syslog_maxlen`) and starts each later part `<user> : (command
/// continued) `: such a part is the user's text throughout and gives only the account. A line
/// the agent cut (`complete` false) is missing readings, so there the folder, the target account
/// and the command are never given.
fn sudo(message: &str, complete: bool) -> Decoded {
    let mut d = Decoded::new("sudo");
    let text = message.trim_start_matches(' ');
    let Some((user, rest)) = text.split_once(" : ") else { return d };
    if user.is_empty() || user.contains(' ') {
        return d;
    }
    // Item `i` is `rest[starts[i]..ends[i]]`; the rest of the line from item `i` is `rest[starts[i]..]`.
    let mut starts = vec![0usize];
    let mut ends = Vec::new();
    for (at, _) in rest.match_indices(" ; ") {
        if starts.len() > MAX_SUDO_ITEMS {
            break;
        }
        ends.push(at);
        starts.push(at + 3);
    }
    ends.push(rest.len());
    if starts.len() > MAX_SUDO_ITEMS || rest.starts_with("(command continued) ") {
        if rest.contains("USER=") {
            d.put("srcuser", user);
            d.put("sudo_ambiguous", "tty,pwd,dstuser,command");
        }
        return d;
    }
    let item = |i: usize| rest.get(*starts.get(i).unwrap_or(&0)..*ends.get(i).unwrap_or(&0)).unwrap_or("");
    let from = |i: usize| rest.get(*starts.get(i).unwrap_or(&0)..).unwrap_or("");
    let value = |i: usize, key: &str| item(i).strip_prefix(key);
    let word = |i: usize, key: &str| value(i, key).filter(|v| !v.is_empty() && !v.contains(' '));
    let n = starts.len();

    // The items before the working folder (or before `USER=` when there is no folder):
    // reasons, then HOST, TTY and CHROOT, each at most once. Gives the terminal, if any.
    let prefix = |end: usize| -> Option<Option<&str>> {
        let mut k = 0;
        while k < end && !SUDO_KEYS.iter().any(|key| item(k).starts_with(key)) {
            k += 1;
        }
        if k < end && word(k, "HOST=").is_some() {
            k += 1;
        }
        let tty = if k < end { value(k, "TTY=") } else { None };
        if tty.is_some() {
            k += 1;
        }
        (k == end || value(k, "CHROOT=").is_some()).then_some(tty)
    };

    let (mut tty, mut pwd, mut dstuser, mut command) = (Agreed::Unread, Agreed::Unread, Agreed::Unread, Agreed::Unread);
    for j in 0..n {
        let Some(runas) = word(j, "USER=") else { continue };
        // Readings of what follows `USER=`: GROUP, TSID, then ENV and COMMAND.
        let mut t = j + 1;
        if t < n && word(t, "GROUP=").is_some() {
            t += 1;
        }
        if t < n && word(t, "TSID=").is_some() {
            t += 1;
        }
        // sudo always ends the line with COMMAND (`list` and `validate` for `-l` and `-v`).
        let mut commands: Vec<Option<&str>> = Vec::new();
        if let Some(c) = from(t).strip_prefix("COMMAND=").filter(|_| t < n) {
            commands.push(Some(c));
        } else if t < n && value(t, "ENV=").is_some() {
            commands.extend((t + 1..n).filter_map(|k| from(k).strip_prefix("COMMAND=")).map(Some));
        }
        if commands.is_empty() {
            continue;
        }
        // Readings of what comes before `USER=`: a folder starting at some `PWD=` item, or none.
        let mut before: Vec<(Option<&str>, Option<&str>)> = Vec::new();
        for i in 0..j {
            if let (Some(_), Some(tty)) = (value(i, "PWD="), prefix(i)) {
                let folder = rest.get(*starts.get(i).unwrap_or(&0) + 4..*ends.get(j - 1).unwrap_or(&0));
                before.push((tty, folder));
            }
        }
        if let Some(tty) = prefix(j) {
            before.push((tty, None));
        }
        if before.is_empty() {
            continue;
        }
        for (t, p) in &before {
            tty.see(*t);
            pwd.see(*p);
        }
        dstuser.see(Some(runas));
        for c in &commands {
            command.see(*c);
        }
    }
    if dstuser == Agreed::Unread {
        return d;
    }
    d.put("srcuser", user);
    let mut unsure = Vec::new();
    for (key, agreed) in [("tty", tty), ("pwd", pwd), ("dstuser", dstuser), ("command", command)] {
        match agreed {
            Agreed::One(_) if !complete && key != "tty" => unsure.push(key),
            Agreed::One(Some(v)) => d.put(key, v),
            Agreed::Differs => unsure.push(key),
            Agreed::One(None) | Agreed::Unread => {}
        }
    }
    if !unsure.is_empty() {
        d.put("sudo_ambiguous", &unsure.join(","));
    }
    d
}

/// su's own lines, from util-linux and from shadow (old and current):
/// - util-linux `[FAILED SU ](to <target>) <user> on <tty>`;
/// - shadow `Successful su for <target> by <user>`, `FAILED su for <target> by <user>`,
///   `+ <tty> <user>:<target>` and `- <tty> <user>:<target>`;
/// - older shadow and Debian `<user> to <target> on <tty>` and `BAD SU <user> to <target> on <tty>`.
///
/// Every form that names both accounts gives `srcuser` (who switched), `dstuser` (to whom)
/// and `user`, the account switched to, which is the member the typed rule for a failed switch
/// to root (5302) tests. The PAM lines su writes (`pam_unix(su:session)`, `pam_unix(su-l:auth)`)
/// are not here: they belong to the `pam` decoder, as the recorded alerts show.
fn su(message: &str) -> Decoded {
    let mut d = Decoded::new("su");
    let text = message.strip_prefix("FAILED SU ").unwrap_or(message);
    if let Some(rest) = text.strip_prefix("(to ") {
        let Some((target, rest)) = rest.split_once(") ") else { return d };
        let Some(at) = rest.rfind(" on ") else { return d };
        su_pair(&mut d, rest.get(..at).unwrap_or(""), target);
    } else if let Some(rest) = text.strip_prefix("Successful su for ").or_else(|| text.strip_prefix("FAILED su for ")) {
        let Some((target, user)) = rest.split_once(" by ") else { return d };
        su_pair(&mut d, user, target);
    } else if let Some(rest) = text.strip_prefix("+ ").or_else(|| text.strip_prefix("- ")) {
        let Some((_, pair)) = rest.split_once(' ') else { return d };
        let Some((user, target)) = pair.split_once(':') else { return d };
        if !user.contains(' ') && !target.contains(' ') {
            su_pair(&mut d, user, target);
        }
    } else if let Some(rest) = text.strip_prefix("BAD SU ").or(Some(text)) {
        // `<user> to <target> on <tty>`: both names are single words in this form.
        let Some((user, rest)) = rest.split_once(" to ") else { return d };
        let Some((target, tty)) = rest.split_once(" on ") else { return d };
        if !user.contains(' ') && !target.contains(' ') && !tty.is_empty() {
            su_pair(&mut d, user, target);
        }
    }
    d
}

/// The members every su form that names both accounts gives.
fn su_pair(d: &mut Decoded, user: &str, target: &str) {
    d.put("srcuser", user);
    d.put("dstuser", target);
    d.put("user", target);
}

/// The login manager's session lines: `New session <id> of user <user>.`,
/// `Session <id> logged out. Waiting for processes to exit.` and `Removed session <id>.`.
/// No typed rule tests them (checked against every top-level rule), so they only become
/// known lines: the decoder is named `systemd-logind`, which no rule or category list names,
/// and the members (`session_id`, `session_user`, `session_event`) are names no rule reads.
/// Any other message of the program is not decoded.
fn logind(message: &str) -> Option<Decoded> {
    let word = |s: &str, max: usize| (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic());
    let id = |s: &str| word(s, 16) && s.bytes().all(|b| b.is_ascii_alphanumeric());
    let mut d = Decoded::new("systemd-logind");
    if let Some(rest) = message.strip_prefix("New session ") {
        let (session, user) = rest.split_once(" of user ")?;
        let user = user.strip_suffix('.')?;
        if !id(session) || !word(user, 256) {
            return None;
        }
        d.put("session_id", session);
        d.put("session_user", user);
        d.put("session_event", "new");
    } else if let Some(rest) = message.strip_prefix("Session ") {
        let session = rest.strip_suffix(" logged out. Waiting for processes to exit.").filter(|s| id(s))?;
        d.put("session_id", session);
        d.put("session_event", "logged_out");
    } else {
        let session = message.strip_prefix("Removed session ")?.strip_suffix('.').filter(|s| id(s))?;
        d.put("session_id", session);
        d.put("session_event", "removed");
    }
    Some(d)
}

/// `password check failed for user (<user>)`.
fn unix_chkpwd(message: &str) -> Decoded {
    let mut d = Decoded::new("unix_chkpwd");
    if let Some(user) = message.strip_prefix("password check failed for user (").and_then(|u| u.strip_suffix(')')) {
        d.put("dstuser", user);
    }
    d
}

/// The kernel's netfilter log prefix written by UFW: `[UFW <action>] IN=.. SRC=.. DST=..
/// PROTO=.. SPT=.. DPT=..`, optionally after the kernel's `[<uptime>]` stamp.
fn kernel_ufw(message: &str) -> Decoded {
    let mut d = Decoded::new("kernel");
    let Some(start) = message.find("[UFW ") else { return d };
    let rest = message.get(start + 1..).unwrap_or("");
    let Some((action, pairs)) = rest.split_once("] ") else { return d };
    if action.len() > 32 {
        return d;
    }
    d.put("action", action);
    for pair in pairs.split(' ').take(64) {
        let Some((key, value)) = pair.split_once('=') else { continue };
        match key {
            "SRC" if is_ip(value) => d.put("srcip", value),
            "DST" if is_ip(value) => d.put("dstip", value),
            "PROTO" if value.len() <= 16 => d.put("protocol", value),
            "SPT" if is_port(value) => d.put("srcport", value),
            "DPT" if is_port(value) => d.put("dstport", value),
            _ => {}
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(d: &Decoded) -> Vec<(&str, &str)> {
        d.fields.iter().map(|(k, v)| (*k, v.as_str())).collect()
    }

    #[test]
    fn sshd_lines() {
        let cases: &[(&str, &[(&str, &str)])] = &[
            (
                "Accepted publickey for user1 from 192.0.2.10 port 50022 ssh2: ED25519 SHA256:abc",
                &[("dstuser", "user1"), ("srcip", "192.0.2.10"), ("srcport", "50022")],
            ),
            (
                "Failed password for invalid user user 2 from 2001:db8::1 port 4 ssh2",
                &[("srcuser", "user 2"), ("srcip", "2001:db8::1"), ("srcport", "4")],
            ),
            ("Failed password for user1 from 192.0.2.10 port 22 ssh2", &[("dstuser", "user1"), ("srcip", "192.0.2.10"), ("srcport", "22")]),
            ("Invalid user user1 from 192.0.2.10 port 22", &[("srcuser", "user1"), ("srcip", "192.0.2.10"), ("srcport", "22")]),
            ("Invalid user  from 192.0.2.10 port 22", &[("srcip", "192.0.2.10"), ("srcport", "22")]),
            (
                "User user1 from 192.0.2.10 not allowed because not listed in AllowUsers",
                &[("dstuser", "user1"), ("srcip", "192.0.2.10")],
            ),
            (
                "Connection closed by authenticating user user1 192.0.2.10 port 22 [preauth]",
                &[("dstuser", "user1"), ("srcip", "192.0.2.10"), ("srcport", "22")],
            ),
            ("Connection reset by 192.0.2.10 port 22 [preauth]", &[("srcip", "192.0.2.10"), ("srcport", "22")]),
            (
                "Disconnected from invalid user user1 192.0.2.10 port 22 [preauth]",
                &[("srcuser", "user1"), ("srcip", "192.0.2.10"), ("srcport", "22")],
            ),
            ("Received disconnect from 192.0.2.10 port 22:11: Bye Bye [preauth]", &[("srcip", "192.0.2.10"), ("srcport", "22")]),
            (
                "PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.10  user=user1",
                &[("uid", "0"), ("euid", "0"), ("tty", "ssh"), ("srcip", "192.0.2.10"), ("dstuser", "user1")],
            ),
            ("Read error from remote host 192.0.2.10 port 22: Connection reset by peer", &[]),
            ("Invalid user user1 from host1.example port 22", &[]),
            ("Accepted publickey for user1 from 192.0.2.10 port 999999 ssh2", &[("dstuser", "user1"), ("srcip", "192.0.2.10")]),
        ];
        for (line, want) in cases {
            let d = decode("sshd", line, false, true).unwrap();
            assert_eq!(d.name, "sshd");
            assert_eq!(fields(&d), *want, "{line}");
        }
    }

    /// Wave 6 I1: the user name is chosen by whoever signs in, and so is a certificate's key id
    /// in a publickey detail (it follows the real address). Neither can set the address or port
    /// the rules count; when both are chosen the line can hide them at most.
    #[test]
    fn sshd_chosen_text_cannot_set_the_address() {
        let cases: &[(&str, &[(&str, &str)])] = &[
            // A key id carrying ` from <ip> port <port>` after the real address (was 203.0.113.9).
            (
                "Failed publickey for root from 192.0.2.10 port 50022 ssh2: ED25519-CERT SHA256:abc ID x from 203.0.113.9 port 1 (serial 1) CA ED25519 SHA256:def",
                &[("dstuser", "root"), ("srcip", "192.0.2.10"), ("srcport", "50022")],
            ),
            (
                "Accepted publickey for user1 from 192.0.2.10 port 50022 ssh2: ED25519-CERT SHA256:abc ID a from 203.0.113.9 (serial 1)",
                &[("dstuser", "user1"), ("srcip", "192.0.2.10"), ("srcport", "50022")],
            ),
            // A password line never has a detail: `: ` inside the name is the name.
            (
                "Failed password for invalid user a from 203.0.113.9 port 1 ssh2: x from 192.0.2.10 port 22 ssh2",
                &[("srcuser", "a from 203.0.113.9 port 1 ssh2: x"), ("srcip", "192.0.2.10"), ("srcport", "22")],
            ),
            (
                "Failed keyboard-interactive/pam for invalid user a from 203.0.113.9 port 1 ssh2 from 192.0.2.10 port 22 ssh2",
                &[("srcuser", "a from 203.0.113.9 port 1 ssh2"), ("srcip", "192.0.2.10"), ("srcport", "22")],
            ),
            // Name and key id both chosen: two readings disagree, so neither value is given.
            (
                "Failed publickey for invalid user a from 203.0.113.9 port 1 ssh2: k from 192.0.2.10 port 22 ssh2: ED25519-CERT SHA256:abc ID b from 198.51.100.7 port 2",
                &[],
            ),
            // Readings that agree on the address keep it, never the user.
            (
                "Failed publickey for invalid user a from 192.0.2.10 port 22 ssh2: k from 192.0.2.10 port 22 ssh2: ED25519 SHA256:abc",
                &[("srcip", "192.0.2.10"), ("srcport", "22")],
            ),
            // `Invalid user` ends at the port.
            (
                "Invalid user a from 203.0.113.9 port 1 from 192.0.2.10 port 22",
                &[("srcuser", "a from 203.0.113.9 port 1"), ("srcip", "192.0.2.10"), ("srcport", "22")],
            ),
            // `User ... not allowed because`: the name may hold the phrase itself (was 203.0.113.9).
            (
                "User a from 203.0.113.9 not allowed because x from 192.0.2.10 not allowed because not listed in AllowUsers",
                &[("dstuser", "a from 203.0.113.9 not allowed because x"), ("srcip", "192.0.2.10")],
            ),
            (
                "error: maximum authentication attempts exceeded for invalid user a from 203.0.113.9 port 1 ssh2 from 192.0.2.10 port 22 ssh2 [preauth]",
                &[("srcuser", "a from 203.0.113.9 port 1 ssh2"), ("srcip", "192.0.2.10"), ("srcport", "22")],
            ),
            // An older form without a port is still read by its address word.
            ("Invalid user user1 from 192.0.2.10", &[("srcuser", "user1"), ("srcip", "192.0.2.10")]),
        ];
        for (line, want) in cases {
            let d = decode("sshd", line, false, true).unwrap();
            assert_eq!(fields(&d), *want, "{line}");
        }
    }

    /// Wave 6 review pass 1, finding 1: a real peer that is not an IP literal (a link-local
    /// address with its zone, a host name under `UseDNS yes`) still counts as the peer part, so
    /// a chosen ` from <ip>` in the user name or key id can no longer stand in for it.
    #[test]
    fn sshd_peer_that_is_not_an_ip_is_not_replaced_by_chosen_text() {
        let cases: &[(&str, &[(&str, &str)])] = &[
            ("Invalid user a from 203.0.113.9 from fe80::1%eth0 port 50022", &[]),
            ("Failed password for invalid user a from 203.0.113.9 from fe80::1%eth0 port 50022 ssh2", &[]),
            (
                "Failed publickey for invalid user a from 203.0.113.9 port 1 ssh2: k from fe80::1%eth0 port 50022 ssh2: ED25519 SHA256:abc",
                &[],
            ),
            (
                "Failed publickey for root from fe80::1%eth0 port 50022 ssh2: ED25519-CERT SHA256:abc ID x from 203.0.113.9 port 1 ssh2: y (serial 1)",
                &[],
            ),
            ("Invalid user a from 203.0.113.9 from host1.example port 50022", &[]),
            ("Invalid user a from 203.0.113.9 port 1 from host1.example port 50022", &[]),
            ("Failed password for invalid user a from 203.0.113.9 from host1.example port 50022 ssh2", &[]),
            (
                "Failed publickey for invalid user a from 203.0.113.9 port 1 ssh2: k from host1.example port 50022 ssh2: ED25519 SHA256:abc",
                &[],
            ),
            (
                "Failed publickey for root from host1.example port 50022 ssh2: ED25519-CERT SHA256:abc ID x from 203.0.113.9 port 1 ssh2: y (serial 1)",
                &[],
            ),
            ("User a from 203.0.113.9 from host1.example not allowed because not listed in AllowUsers", &[]),
            ("User a from 203.0.113.9 from fe80::1%eth0 not allowed because not listed in AllowUsers", &[]),
            (
                "error: maximum authentication attempts exceeded for invalid user a from 203.0.113.9 from host1.example port 50022 ssh2 [preauth]",
                &[],
            ),
            // A real port that is not a valid port, or a line cut inside the peer part.
            (
                "Invalid user a from 203.0.113.9 from 192.0.2.10 port 999999",
                &[("srcuser", "a from 203.0.113.9"), ("srcip", "192.0.2.10")],
            ),
            ("Invalid user a from 203.0.113.9 from fe80::1%eth0 port", &[]),
            ("Invalid user a from 203.0.113.9 from ", &[]),
            ("Invalid user a from 203.0.113.9 from", &[]),
            // A name alone: one reading, a host name gives nothing.
            ("Accepted password for user1 from host1.example port 50022 ssh2", &[]),
            ("User user1 from host1.example not allowed because not listed in AllowUsers", &[]),
        ];
        for (line, want) in cases {
            let d = decode("sshd", line, false, true).unwrap();
            assert_eq!(fields(&d), *want, "{line}");
        }
    }

    /// Wave 6 review pass 1, finding 2: a line of many ` from ` stays linear and gives nothing.
    #[test]
    fn sshd_many_from_words_stay_linear() {
        let line = format!("User {} not allowed because x", " from ".repeat(10_800));
        assert!(line.len() >= 64 * 1000);
        let start = std::time::Instant::now();
        for program in ["sshd", "sshd-session"] {
            assert_eq!(fields(&decode(program, &line, false, true).unwrap()), []);
        }
        // Many readings that all agree keep the address and port, never the user.
        let line = format!("Failed publickey for invalid user a{}", " from 192.0.2.10 port 1 ssh2: k".repeat(2_000));
        assert_eq!(fields(&decode("sshd", &line, false, true).unwrap()), [("srcip", "192.0.2.10"), ("srcport", "1")]);
        assert!(start.elapsed() < std::time::Duration::from_secs(2), "{:?}", start.elapsed());
    }

    /// Wave 6 review pass 1, finding 3: in a disconnect line the port ends the text, so a
    /// ` port ` inside chosen text cannot be read as the peer.
    #[test]
    fn disconnect_port_ends_the_line() {
        let cases: &[(&str, &[(&str, &str)])] = &[
            ("Connection closed by invalid user a 203.0.113.9 port 1 192.0.2.10", &[]),
            ("Disconnected from authenticating user a 203.0.113.9 port 1 host1.example", &[]),
            ("Connection reset by 203.0.113.9 port 1 x", &[]),
            (
                "Connection closed by invalid user a 192.0.2.10 port 50022 [preauth]",
                &[("srcuser", "a"), ("srcip", "192.0.2.10"), ("srcport", "50022")],
            ),
            (
                "Connection closed by invalid user a 203.0.113.9 port 1 192.0.2.10 port 50022 [preauth]",
                &[("srcuser", "a 203.0.113.9 port 1"), ("srcip", "192.0.2.10"), ("srcport", "50022")],
            ),
            (
                "Disconnected from user user1 192.0.2.10 port 22",
                &[("dstuser", "user1"), ("srcip", "192.0.2.10"), ("srcport", "22")],
            ),
        ];
        for (line, want) in cases {
            let d = decode("sshd", line, false, true).unwrap();
            assert_eq!(fields(&d), *want, "{line}");
        }
    }

    #[test]
    fn pam_lines_from_any_program() {
        let d = decode("sshd", "pam_unix(sshd:session): session opened for user user1(uid=1000) by user1(uid=0)", false, true).unwrap();
        assert_eq!((d.name, fields(&d)), ("pam", vec![("dstuser", "user1"), ("srcuser", "user1"), ("uid", "0")]));
        let d = decode("su", "pam_unix(su:session): session opened for user root(uid=0) by (uid=1000)", false, true).unwrap();
        assert_eq!(fields(&d), [("dstuser", "root"), ("uid", "1000")]);
        let d = decode("CRON", "pam_unix(cron:session): session closed for user root", false, true).unwrap();
        assert_eq!((d.name, fields(&d)), ("pam", vec![("dstuser", "root")]));
        let d = decode("sudo", "pam_unix(sudo:auth): authentication failure; logname=user1 uid=1000 euid=0 tty=/dev/pts/0 ruser=user1 rhost=  user=user1", false, true).unwrap();
        assert_eq!(fields(&d), [("uid", "1000"), ("euid", "0"), ("tty", "/dev/pts/0"), ("srcuser", "user1"), ("dstuser", "user1")]);
        // Review F4 sweep: the account name runs to the end of the line and is chosen by
        // whoever signs in; text inside it never sets the address or another member.
        let d = decode("sshd", "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=host-a.example.org  user=a rhost=192.0.2.66 tty=x uid=7", false, true).unwrap();
        assert_eq!(fields(&d), [("uid", "0"), ("euid", "0"), ("tty", "ssh"), ("dstuser", "a rhost=192.0.2.66 tty=x uid=7")]);
        let d = decode("sshd", "PAM 1 more authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost= user=x  user=y", false, true).unwrap();
        assert_eq!(fields(&d), [("uid", "0"), ("euid", "0"), ("tty", "ssh"), ("dstuser", "x  user=y")]);
        // Another PAM module stays with the program's own family.
        let d = decode("sudo", "pam_limits(sudo:session): Could not set limit", false, true).unwrap();
        assert_eq!((d.name, fields(&d)), ("sudo", vec![]));
        assert_eq!(decode("CRON", "(root) CMD (true)", false, true), None);
    }

    #[test]
    fn sudo_lines() {
        let d = sudo("    user1 : PWD=/srv/work ; USER=root ; COMMAND=/usr/bin/true ; x", true);
        assert_eq!(fields(&d), [("srcuser", "user1"), ("pwd", "/srv/work"), ("dstuser", "root"), ("command", "/usr/bin/true ; x")]);
        let d = sudo("user1 : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh", true);
        assert_eq!(fields(&d), [("srcuser", "user1"), ("tty", "pts/0"), ("pwd", "/"), ("dstuser", "root"), ("command", "/bin/sh")]);
        assert!(sudo("  \"key\": \"value\",", true).fields.is_empty());
        assert!(sudo("user1 : a password is required", true).fields.is_empty());
        let d = sudo("user1 : TTY=pts/0 ; PWD=/ ; USER=root ; GROUP=wheel ; TSID=000001 ; ENV=A=1 B=2 ; COMMAND=/bin/sh", true);
        assert_eq!(fields(&d), [("srcuser", "user1"), ("tty", "pts/0"), ("pwd", "/"), ("dstuser", "root"), ("command", "/bin/sh")]);
    }

    /// Review F4: the working folder, the added environment and the command are text the user
    /// chooses. Text inside them never sets another field; a line two ways of reading give
    /// different values for keeps neither value and says so.
    #[test]
    fn sudo_fields_cannot_be_forged_from_chosen_text() {
        // A folder named `/a ; USER=nobody` before the real `USER=root`.
        let d = sudo("u : TTY=pts/0 ; PWD=/a ; USER=nobody ; USER=root ; COMMAND=/bin/sh", true);
        assert_eq!(fields(&d), [("srcuser", "u"), ("tty", "pts/0"), ("pwd", "/a ; USER=nobody"), ("dstuser", "root"), ("command", "/bin/sh")]);
        // A folder that also carries `TTY=` and `COMMAND=` items.
        let d = sudo("u : TTY=pts/0 ; PWD=/a ; TTY=pts/9 ; USER=nobody ; GROUP=x ; USER=root ; COMMAND=/bin/sh", true);
        assert_eq!(fields(&d), [("srcuser", "u"), ("tty", "pts/0"), ("pwd", "/a ; TTY=pts/9 ; USER=nobody ; GROUP=x"), ("dstuser", "root"), ("command", "/bin/sh")]);
        // A command whose arguments look like further items stays the command.
        let d = sudo("u : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo ; USER=nobody", true);
        assert_eq!(fields(&d), [("srcuser", "u"), ("tty", "pts/0"), ("pwd", "/"), ("dstuser", "root"), ("command", "/bin/echo ; USER=nobody")]);
        // A command with a further `USER=` and `COMMAND=` reads two ways (the real line could
        // come from a folder named `/ ; USER=root ; COMMAND=/bin/echo`): the values are left out.
        let d = sudo("u : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo ; USER=x ; COMMAND=/y", true);
        assert_eq!(fields(&d), [("srcuser", "u"), ("tty", "pts/0"), ("sudo_ambiguous", "pwd,dstuser,command")]);
        // Folder and command together can be read two ways: neither reading is kept.
        let d = sudo("u : TTY=pts/0 ; PWD=/a ; USER=nobody ; COMMAND=/x ; USER=root ; COMMAND=/bin/sh", true);
        assert_eq!(fields(&d), [("srcuser", "u"), ("tty", "pts/0"), ("sudo_ambiguous", "pwd,dstuser,command")]);
        // So can the added environment and the command.
        let d = sudo("u : TTY=pts/0 ; PWD=/ ; USER=root ; ENV=A=1 ; COMMAND=/x ; COMMAND=/bin/sh", true);
        assert_eq!(fields(&d), [("srcuser", "u"), ("tty", "pts/0"), ("pwd", "/"), ("dstuser", "root"), ("sudo_ambiguous", "command")]);
        // A folder with more items than are read gives no reading of the account.
        let deep = format!("u : TTY=pts/0 ; PWD=/a{} ; USER=root ; COMMAND=/bin/sh", " ; x".repeat(200));
        assert_eq!(fields(&sudo(&deep, true)), [("srcuser", "u"), ("sudo_ambiguous", "tty,pwd,dstuser,command")]);
    }

    /// Wave 15J: sudo starts each later part of a split long line with its own marker. The part
    /// is the user's command text: nothing in it is a field.
    #[test]
    fn sudo_continued_part_sets_no_field() {
        let d = sudo("   user1 : (command continued) x ; TTY=pts/0 ; PWD=/ ; USER=nobody ; COMMAND=/usr/bin/true", true);
        assert_eq!(fields(&d), [("srcuser", "user1"), ("sudo_ambiguous", "tty,pwd,dstuser,command")]);
        assert!(sudo("user1 : (command continued) --flag", true).fields.is_empty());
    }

    /// Wave 15J: past the cut there may be another `USER=` and `COMMAND=`, so a folder named
    /// `/a ; USER=nobody ; COMMAND=/x...` must not set the account on a cut line.
    #[test]
    fn cut_sudo_line_gives_no_chosen_field() {
        let d = sudo("u : TTY=pts/0 ; PWD=/a ; USER=nobody ; COMMAND=/x yyyyyyyy", false);
        assert_eq!(fields(&d), [("srcuser", "u"), ("tty", "pts/0"), ("sudo_ambiguous", "pwd,dstuser,command")]);
    }

    /// Wave 15J: an FTP server gives PAM the client's chosen name as `ruser`, before `rhost`.
    #[test]
    fn pam_chosen_remote_user_cannot_set_the_address() {
        let line = |ruser: &str, rhost: &str, user: &str| {
            let text = format!("pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser={ruser} rhost={rhost}{user}");
            let d = decode("vsftpd", &text, false, true).unwrap();
            d.fields.into_iter().find(|(k, _)| *k == "srcip").map(|(_, v)| v)
        };
        assert_eq!(line("user1", "192.0.2.10", "  user=user1").as_deref(), Some("192.0.2.10"));
        assert_eq!(line("x rhost=203.0.113.9", "192.0.2.10", ""), None);
        assert_eq!(line("x rhost=203.0.113.9  user=root", "192.0.2.10", ""), None);
        assert_eq!(line("x rhost=203.0.113.9", "", ""), None);
        assert_eq!(line("x rhost=203.0.113.9", "host1.example.test", ""), None);
        // The name cut short at ` user=` no longer hides the real address either.
        assert_eq!(line("x user=y", "192.0.2.10", "").as_deref(), Some("192.0.2.10"));
    }

    /// Wave 15J pass 2: past the cut there may be a second `rhost=`, the real one, so a cut line of
    /// a service that sets `ruser` gives no address. sshd never sets `ruser`: its line still does.
    #[test]
    fn cut_pam_line_gives_no_chosen_address() {
        let srcip = |service: &str, ruser: &str, complete: bool| {
            let text = format!("pam_unix({service}:auth): authentication failure; logname= uid=0 euid=0 tty=x ruser={ruser} rhost=192.0.2.10  user=user1");
            let d = decode(service, &text, false, complete).unwrap();
            d.fields.into_iter().find(|(k, _)| *k == "srcip").map(|(_, v)| v)
        };
        assert_eq!(srcip("vsftpd", "", true).as_deref(), Some("192.0.2.10"));
        assert_eq!(srcip("vsftpd", "", false), None);
        assert_eq!(srcip("sshd", "", false).as_deref(), Some("192.0.2.10"));
    }

    #[test]
    fn su_and_kernel_lines() {
        let pair = [("srcuser", "user1"), ("dstuser", "root"), ("user", "root")];
        assert_eq!(fields(&su("(to root) user1 on pts/0")), pair);
        assert_eq!(fields(&su("FAILED SU (to root) user1 on pts/0")), pair);
        assert_eq!(fields(&su("+ pts/0 user1:root")), pair);
        assert_eq!(fields(&su("user1 to root on /dev/pts/0")), pair);
        assert_eq!(fields(&su("BAD SU user1 to root on /dev/pts/0")), pair);
        let d = kernel_ufw("[12.5] [UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.10 DST=192.0.2.20 LEN=60 PROTO=TCP SPT=40000 DPT=22 WINDOW=1");
        assert_eq!(
            fields(&d),
            [("action", "UFW BLOCK"), ("srcip", "192.0.2.10"), ("dstip", "192.0.2.20"), ("protocol", "TCP"), ("srcport", "40000"), ("dstport", "22")]
        );
        assert_eq!(decode("kernel", "[UFW BLOCK] SRC=192.0.2.10", false, true), None);
    }

    #[test]
    fn headers() {
        let h = header("Nov  1 02:03:04 host1 sshd[42]: Accepted x").unwrap();
        assert_eq!((h.timestamp, h.hostname, h.program, h.message), ("Nov  1 02:03:04", "host1", "sshd", "Accepted x"));
        let h = header("2026-11-01T02:03:04.5+00:00 host1 CRON: text").unwrap();
        assert_eq!((h.timestamp, h.program, h.message), ("2026-11-01T02:03:04.5+00:00", "CRON", "text"));
        for bad in ["Nov 1 02:03:04 host1 sshd: x", "Nov  1 02:03:04 host1 sshd[]: x", "Nov  1 02:03:04 host1", "{\"a\":1}", "2026-11-01 host1 a: b"] {
            assert_eq!(header(bad), None, "{bad}");
        }
    }
}
