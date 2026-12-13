//! The members and bounds of every item's `message`, as tables, and the check that holds a
//! message to them (design tables "The layers" and "Per case kind: the seed").
//!
//! Free text ([`T::Text`]) may appear only under a member named `untrusted`; the check refuses
//! it anywhere else (`free_text_outside_untrusted`), and a test walks every table to make sure
//! no table puts it elsewhere. Strings outside `untrusted` are codes, names, addresses or times
//! in fixed forms, or a short sentence the manager or the rule set wrote ([`T::Plain`]).

use crate::error::{AiError, AiResult, ensure};
use spud_proto::{Map, Value};

/// The shape of one value.
#[derive(Clone, Copy, Debug)]
pub(crate) enum T {
    /// A code: `[a-z0-9_.+-]`, 1 to n characters.
    Code(usize),
    /// A name or id from configuration or a rule set: `[A-Za-z0-9_.:/+-]`, 1 to n characters.
    Name(usize),
    /// A sentence the manager, the owner's site file or a rule set wrote: printable ASCII,
    /// 1 to n characters.
    Plain(usize),
    /// Text written on the watched machine, as [`super::clean::clean`] leaves it: only under
    /// `untrusted`.
    Text(usize),
    /// The account of a login: [`super::clean::account_value_ok`]; only under `untrusted`.
    Account,
    /// An integer in this range.
    Int(i64, i64),
    /// true or false.
    Bool,
    /// The constant true (a flag that is left out when false).
    True,
    /// An IP address literal in its usual form.
    Addr,
    /// `YYYY-MM-DD`.
    Day,
    /// A time with its day, `YYYY-MM-DDTHH:MM:SSZ`; documents built before 2026-11-27 have
    /// `HH:MM:SSZ` here, which is still read (review 2026-11-27, F9).
    Clock,
    /// A time relative to the seed: `+0s`, `-4m25s`, `+1h2m3s`.
    Rel,
    /// A window: `<rel>..<rel>`, `<time>..<time>`, or (documents built before 2026-11-27)
    /// `<clock>..<clock>`.
    Window,
    /// One of these words.
    Enum(&'static [&'static str]),
    /// A list of at most n values.
    List(&'static T, usize),
    /// An object with exactly these members (required ones always).
    Obj(&'static [F]),
    /// An object of at most n members, keys of the first shape, values of the second.
    Dict(&'static T, &'static T, usize),
    /// null or the shape.
    Null(&'static T),
}

/// One member of an object.
#[derive(Clone, Copy, Debug)]
pub(crate) struct F {
    pub name: &'static str,
    pub t: T,
    pub required: bool,
}

pub(crate) const fn req(name: &'static str, t: T) -> F {
    F { name, t, required: true }
}
pub(crate) const fn opt(name: &'static str, t: T) -> F {
    F { name, t, required: false }
}

/// The member under which free text may appear.
pub const UNTRUSTED: &str = "untrusted";

// ---------------------------------------------------------------------------------------------
// Bounds of the free-text members (design, in characters).
// ---------------------------------------------------------------------------------------------

/// `line` of a seed.
pub const LINE_MAX: usize = 300;
/// What `line` is shortened to when the budget needs it.
pub const LINE_SHORT: usize = 120;
/// `account` and `run_as`.
pub const ACCOUNT_TEXT_MAX: usize = 32;
/// The longest account value shown: the replacement text for a value that is not an account
/// name, `(not an account name, N characters)`.
pub const ACCOUNT_SHOWN_MAX: usize = 48;
/// `command` (after the argument policy).
pub const COMMAND_MAX: usize = 200;
/// `cwd`.
pub const CWD_MAX: usize = 120;
/// `tty`.
pub const TTY_MAX: usize = 16;
/// `exe`.
pub const EXE_MAX: usize = 160;
/// `comm`.
pub const COMM_MAX: usize = 16;
/// Each of `args`.
pub const ARG_MAX: usize = 64;
/// Most `args`.
pub const ARGS_MAX: usize = 8;
/// `path` of a file change or a member.
pub const PATH_MAX: usize = 160;
/// Watched `root`.
pub const ROOT_MAX: usize = 80;
/// `file` of a tailed line.
pub const FILE_MAX: usize = 120;
/// `url` of a tailed line.
pub const URL_MAX: usize = 160;
/// `list` of a flow alert.
pub const LIST_MAX: usize = 40;
/// An announcement's reason.
pub const OWNER_REASON_MAX: usize = 80;

/// `rule.says`, a nearby case's `says`.
pub const SAYS_MAX: usize = 120;
/// An imported alert's own description.
pub const SAYS_IMPORTED_MAX: usize = 160;
/// Most `rule.groups`.
pub const GROUPS_MAX: usize = 3;
/// Most case members shown.
pub const MEMBERS_MAX: usize = 6;
/// Members kept when the budget needs it.
pub const MEMBERS_KEPT: usize = 3;
/// Most `hours_utc`.
pub const HOURS_MAX: usize = 6;
/// `same_combination.hours_spread` when it was seen at more than [`HOURS_MAX`] different hours
/// (the list is then left out). The only value written; never shown beside `hours_utc`.
pub const HOURS_MANY: &str = "many";
/// Most `each_part` entries.
pub const PARTS_MAX: usize = 5;
/// Most nearby cases.
pub const NEARBY_CASES_MAX: usize = 4;
/// Most login sources and remote endpoints.
pub const SOURCES_MAX: usize = 3;
/// Most `never_close` codes.
pub const NEVER_CLOSE_MAX: usize = 6;

// ---------------------------------------------------------------------------------------------
// Shared pieces.
// ---------------------------------------------------------------------------------------------

const BIG: i64 = 1_000_000_000_000;
/// The largest count a document holds.
pub(crate) const COUNT_MAX: u64 = BIG as u64;
const COUNT: T = T::Int(0, BIG);
const ID: T = T::Int(0, 4_294_967_295);
const CODES8: T = T::List(&T::Code(40), 8);

/// Wire names of a login's outcome.
pub const LOGIN_OUTCOMES: [&str; 5] = ["accepted", "failed", "invalid_user", "session_opened", "session_closed"];
/// Wire names of a privilege change's outcome.
pub const PRIVILEGE_OUTCOMES: [&str; 3] = ["command_run", "wrong_password", "not_allowed"];
/// Programs of a privilege change.
pub const PRIVILEGE_PROGRAMS: [&str; 3] = ["sudo", "su", "pkexec"];
/// Parts `baseline_context.each_part` may name.
pub const PARTS: [&str; 7] = ["account", "run_as", "program", "command", "source_address", "path", "folder"];
/// `rules_context.closing`.
pub const CLOSING: [&str; 2] = ["would_close", "stays_open"];

const RULE: T = T::Obj(&[
    req("id", T::Name(32)),
    req("says", T::Plain(SAYS_MAX)),
    req("groups", T::List(&T::Code(40), GROUPS_MAX)),
    req("level", T::Int(0, 16)),
]);

/// Members a seed `what` may carry besides its own: where it came from, whether the writer was
/// verified, and that the sensor sent no text for it.
const SOURCE: F = opt("source", T::Code(32));
const WRITER: F = opt("writer_verified", T::Bool);
const OMITTED: F = opt("text_omitted", T::True);

// ---------------------------------------------------------------------------------------------
// Seed kinds.
// ---------------------------------------------------------------------------------------------

const LOGIN_WHAT: &[F] = &[
    req("outcome", T::Enum(&LOGIN_OUTCOMES)),
    opt("method", T::Code(32)),
    opt("source_address", T::Addr),
    opt("address_outside", T::Bool),
    SOURCE,
    WRITER,
    OMITTED,
];
/// A login's account: at most [`ACCOUNT_TEXT_MAX`], or for a failed login an account name or
/// the replacement text ([`ACCOUNT_SHOWN_MAX`]); the document check holds it to the rule its
/// `outcome` asks for.
const LOGIN_UNTRUSTED: &[F] = &[opt("account", T::Text(ACCOUNT_SHOWN_MAX)), opt("line", T::Text(LINE_MAX))];

const PRIVILEGE_WHAT: &[F] = &[
    req("outcome", T::Enum(&PRIVILEGE_OUTCOMES)),
    req("program", T::Enum(&PRIVILEGE_PROGRAMS)),
    opt("parts_removed", COUNT),
    SOURCE,
    WRITER,
    OMITTED,
];
const PRIVILEGE_UNTRUSTED: &[F] = &[
    opt("account", T::Text(ACCOUNT_TEXT_MAX)),
    opt("run_as", T::Text(ACCOUNT_TEXT_MAX)),
    opt("command", T::Text(COMMAND_MAX)),
    opt("cwd", T::Text(CWD_MAX)),
    opt("tty", T::Text(TTY_MAX)),
    opt("line", T::Text(LINE_MAX)),
];

/// `success` is left out when the audit record carried no outcome.
const PROGRAM_WHAT: &[F] = &[
    opt("success", T::Bool),
    opt("exit", T::Int(-4_294_967_296, 4_294_967_295)),
    opt("pid", ID),
    opt("ppid", ID),
    opt("uid", ID),
    opt("euid", ID),
    opt("auid", ID),
    opt("session", ID),
    opt("key", T::Name(64)),
    opt("record_types", CODES8),
    opt("args_complete", COUNT),
    opt("args_redacted", COUNT),
    SOURCE,
    WRITER,
];
const PROGRAM_UNTRUSTED: &[F] = &[
    opt("exe", T::Text(EXE_MAX)),
    opt("comm", T::Text(COMM_MAX)),
    opt("args", T::List(&T::Text(ARG_MAX), ARGS_MAX)),
    opt("cwd", T::Text(CWD_MAX)),
    opt("tty", T::Text(TTY_MAX)),
];

const FILE_WHAT: &[F] = &[
    req("change", T::Code(32)),
    opt("group", T::Code(32)),
    opt("changed", CODES8),
    opt("size_before", COUNT),
    opt("size_after", COUNT),
    opt("mode_before", T::Name(16)),
    opt("mode_after", T::Name(16)),
    opt("owner_uid_before", ID),
    opt("owner_uid_after", ID),
    opt("content_hashed", T::Bool),
    SOURCE,
    WRITER,
];
const FILE_UNTRUSTED: &[F] = &[opt("path", T::Text(PATH_MAX)), opt("root", T::Text(ROOT_MAX))];

const LOG_WHAT: &[F] = &[
    req("decoder", T::Name(40)),
    opt("status", T::Int(0, 999_999)),
    opt("method", T::Name(16)),
    opt("address", T::Addr),
    SOURCE,
    WRITER,
    OMITTED,
];
const LOG_UNTRUSTED: &[F] =
    &[opt("file", T::Text(FILE_MAX)), opt("url", T::Text(URL_MAX)), opt("line", T::Text(LINE_MAX))];

const FLOW_WHAT: &[F] = &[
    req("type", T::Code(40)),
    opt("words", T::Plain(SAYS_MAX)),
    opt("source_address", T::Addr),
    opt("destination_address", T::Addr),
    opt("port", T::Int(0, 65535)),
    opt("networks", T::List(&T::Name(40), 4)),
    opt("counts", T::Dict(&T::Code(32), &COUNT, 6)),
    opt("transport", T::Code(16)),
    opt("source_port", T::Int(0, 65535)),
    opt("packets", COUNT),
    opt("bytes", COUNT),
    opt("direction", T::Code(16)),
    opt("tcp_flags", T::Int(0, 255)),
    opt("in_if", ID),
    opt("out_if", ID),
    super::signals::SEED_ASSURANCE,
    super::signals::SEED_AUTHORITY,
    SOURCE,
];
const FLOW_UNTRUSTED: &[F] = &[opt("list", T::Text(LIST_MAX))];

const GATEWAY_WHAT: &[F] = &[
    req("class", T::Code(40)),
    req("name", T::Name(64)),
    opt("category", T::Code(40)),
    opt("action", T::Code(40)),
    opt("source_address", T::Addr),
    opt("destination_address", T::Addr),
    opt("source_port", T::Int(0, 65535)),
    opt("destination_port", T::Int(0, 65535)),
    opt("ips_signature_id", T::Name(20)),
    opt("transport", T::Code(16)),
    SOURCE,
];

const STORAGE_WHAT: &[F] = &[
    req("service", T::Name(40)),
    req("event", T::Name(64)),
    opt("success", T::Bool),
    opt("endpoint", T::Name(120)),
    SOURCE,
];

const IMPORTED_WHAT: &[F] = &[
    req("like", T::Enum(&["login", "privilege_change", "program_start", "file_change", "log_line"])),
    req("their_rule", T::Name(32)),
    req("their_level", T::Int(0, 16)),
    opt("groups", T::List(&T::Name(40), 6)),
    opt("decoder", T::Name(40)),
    opt("location", T::Name(120)),
    opt("says_imported", T::Plain(SAYS_IMPORTED_MAX)),
    SOURCE,
    OMITTED,
];
/// An imported alert carries the free-text members of the sensor kind it is like.
const IMPORTED_UNTRUSTED: &[F] = &[
    opt("account", T::Text(ACCOUNT_TEXT_MAX)),
    opt("run_as", T::Text(ACCOUNT_TEXT_MAX)),
    opt("command", T::Text(COMMAND_MAX)),
    opt("cwd", T::Text(CWD_MAX)),
    opt("tty", T::Text(TTY_MAX)),
    opt("exe", T::Text(EXE_MAX)),
    opt("path", T::Text(PATH_MAX)),
    opt("file", T::Text(FILE_MAX)),
    opt("url", T::Text(URL_MAX)),
    opt("line", T::Text(LINE_MAX)),
];

/// Flags every item's message may carry: something was cut, non-ASCII characters replaced.
const CUT: F = opt("cut", T::True);
const NON_ASCII: F = opt("non_ascii", T::Int(1, BIG));

macro_rules! seed_shape {
    ($what:expr, $untrusted:expr) => {
        T::Obj(&[req("rule", RULE), req("what", T::Obj($what)), opt(UNTRUSTED, T::Obj($untrusted)), CUT, NON_ASCII])
    };
    ($what:expr) => {
        T::Obj(&[req("rule", RULE), req("what", T::Obj($what)), CUT, NON_ASCII])
    };
}

pub(crate) const LOGIN: T = seed_shape!(LOGIN_WHAT, LOGIN_UNTRUSTED);
pub(crate) const PRIVILEGE_CHANGE: T = seed_shape!(PRIVILEGE_WHAT, PRIVILEGE_UNTRUSTED);
pub(crate) const PROGRAM_START: T = seed_shape!(PROGRAM_WHAT, PROGRAM_UNTRUSTED);
pub(crate) const FILE_CHANGE: T = seed_shape!(FILE_WHAT, FILE_UNTRUSTED);
pub(crate) const LOG_LINE: T = seed_shape!(LOG_WHAT, LOG_UNTRUSTED);
pub(crate) const FLOW_ALERT: T = seed_shape!(FLOW_WHAT, FLOW_UNTRUSTED);
pub(crate) const GATEWAY_EVENT: T = seed_shape!(GATEWAY_WHAT);
pub(crate) const STORAGE_AUDIT: T = seed_shape!(STORAGE_WHAT);
pub(crate) const IMPORTED_ALERT: T = seed_shape!(IMPORTED_WHAT, IMPORTED_UNTRUSTED);

// ---------------------------------------------------------------------------------------------
// Context items.
// ---------------------------------------------------------------------------------------------

const MEMBER: T = T::Obj(&[
    req("at", T::Rel),
    req("part", T::Plain(40)),
    req("rule", T::Name(32)),
    opt(UNTRUSTED, T::Obj(&[req("path", T::Text(PATH_MAX))])),
]);
pub(crate) const CASE_MEMBERS: T = T::Obj(&[
    req("count", T::Int(2, BIG)),
    req("first", T::Clock),
    req("last", T::Clock),
    req("members", T::List(&MEMBER, MEMBERS_MAX)),
    opt("more", T::Int(1, BIG)),
    opt("announced", COUNT),
    CUT,
    NON_ASCII,
]);

const ANNOUNCED: T = T::Obj(&[
    req("marker", T::Code(32)),
    opt("reason", T::Code(40)),
    opt("window", T::Window),
    opt("new_hash_matches", T::Null(&T::Bool)),
    opt(UNTRUSTED, T::Obj(&[req("owner_reason", T::Text(OWNER_REASON_MAX))])),
]);
pub(crate) const BASELINE_CONTEXT: T = T::Obj(&[
    req(
        "same_combination",
        T::Obj(&[
            req("seen", COUNT),
            opt("first", T::Day),
            opt("last", T::Day),
            opt("hours_utc", T::List(&T::Int(0, 23), HOURS_MAX)),
            opt("hours_spread", T::Enum(&[HOURS_MANY])),
            opt("routine", COUNT),
        ]),
    ),
    opt("each_part", T::Dict(&T::Enum(&PARTS), &T::Obj(&[req("seen", COUNT), opt("first", T::Day)]), PARTS_MAX)),
    req(
        "near_binding",
        T::Null(&T::Obj(&[req("kind", T::Code(40)), req("matched", CODES8), req("differs", CODES8)])),
    ),
    req("announced", T::Null(&ANNOUNCED)),
    CUT,
    NON_ASCII,
]);

/// `trial`: every ending counted is one a manager running in trial would have made, none real.
pub(crate) const HISTORY_CONTEXT: T = T::Obj(&[
    opt("trial", T::True),
    req("window_days", T::Int(1, 366)),
    req("same_kind_here", COUNT),
    req("would_close", T::Dict(&T::Code(40), &COUNT, 8)),
    req("stayed_open", COUNT),
    req("owner_agreed", COUNT),
    req("owner_disagreed", COUNT),
    req("reopened", COUNT),
    req("model", T::Dict(&T::Code(40), &COUNT, 8)),
]);

const NEARBY_CASE: T = T::Obj(&[
    req("at", T::Rel),
    req("rule", T::Name(32)),
    req("says", T::Plain(SAYS_MAX)),
    req("first_appearance", T::Bool),
    req(
        "what",
        T::Obj(&[
            opt("outcome", T::Code(32)),
            opt("method", T::Code(32)),
            opt("program", T::Code(32)),
            opt("source_address", T::Addr),
            opt("address_outside", T::Bool),
        ]),
    ),
    opt(UNTRUSTED, T::Obj(&[req("account", T::Account)])),
]);
const ADDRS: T = T::List(&T::Addr, SOURCES_MAX);
pub(crate) const NEARBY_CONTEXT: T = T::Obj(&[
    req("window", T::Window),
    opt("other_cases", T::List(&NEARBY_CASE, NEARBY_CASES_MAX)),
    opt(
        "logins",
        T::Obj(&[req("accepted", COUNT), req("failed", COUNT), req("sources", ADDRS), opt("first_time_sources", ADDRS)]),
    ),
    opt("same_source_other_machines", COUNT),
    CUT,
    NON_ASCII,
]);

pub(crate) const NETWORK_CONTEXT: T = T::Obj(&[
    req("window", T::Window),
    req("records", T::Dict(&T::Code(32), &COUNT, 8)),
    req("top_remote", ADDRS),
    opt("baseline_conn_p95", COUNT),
    opt("above_baseline", T::Bool),
    opt("outside_remotes", COUNT),
]);

/// `dns_context.assurance`: what the summary's device claim is.
pub(crate) const DNS_ASSURANCE: &str = "claim_not_proof";
/// `dns_context.holder` codes.
pub const DNS_HOLDERS: [&str; 4] = ["claimed", "unresolved", "not_listed", "unknown"];
pub(crate) const DNS_CONTEXT: T = T::Obj(&[
    req("address", T::Addr),
    req("window", T::Window),
    req("stale", T::Bool),
    req("assurance", T::Enum(&[DNS_ASSURANCE])),
    req("holder", T::Enum(&DNS_HOLDERS)),
    opt("mac_claim", T::Name(17)),
    opt("queries", COUNT),
    opt("nxdomain", COUNT),
    opt("servfail", COUNT),
    opt("devices_truncated", T::Bool),
]);

/// A hardware address in lowercase colon form, unicast and not all zero (the DNS summary's
/// `mac_claim`, as its receiver checks it).
pub(crate) fn is_mac(s: &str) -> bool {
    let b = s.as_bytes();
    let shape = b.len() == 17
        && b.iter().enumerate().all(|(i, c)| if i % 3 == 2 { *c == b':' } else { c.is_ascii_digit() || (b'a'..=b'f').contains(c) });
    shape && s.get(..2).and_then(|h| u8::from_str_radix(h, 16).ok()).is_some_and(|f| f & 1 == 0) && s != "00:00:00:00:00:00"
}

/// `signals` (see [`super::signals`]) holds the item's only text a machine chose; `cut` and
/// `non_ascii` come only with it.
pub(crate) const RULES_CONTEXT: T = T::Obj(&[
    req("first_appearance", T::Bool),
    req("never_close", T::List(&T::Code(48), NEVER_CLOSE_MAX)),
    req("closing", T::Enum(&CLOSING)),
    opt("class", T::Code(48)),
    req("actions", T::Code(48)),
    opt("signals", super::signals::SIGNALS),
    CUT,
    NON_ASCII,
]);

/// `explain_context` (see [`super::explain`]): every part optional, at least one present (the
/// document check holds that). Codes from fixed lists; text a machine or device chose only under
/// `untrusted`.
const PACKAGE_ACTION: T = T::Obj(&[
    req("at", T::Rel),
    req("manager", T::Enum(&super::explain::PACKAGE_MANAGERS)),
    req("origin", T::Enum(&super::explain::PACKAGE_ORIGINS)),
    req("action", T::Enum(&super::explain::PACKAGE_ACTIONS)),
    req(
        UNTRUSTED,
        T::Obj(&[
            req("package", T::Text(super::explain::PACKAGE_TEXT_MAX)),
            opt("old", T::Text(super::explain::PACKAGE_TEXT_MAX)),
            opt("new", T::Text(super::explain::PACKAGE_TEXT_MAX)),
        ]),
    ),
]);
const PEER_PORT: T = T::Obj(&[
    req("port", T::Int(0, 65535)),
    req("service", T::Code(40)),
    req("risk", T::Code(24)),
    opt("count", COUNT),
]);
const NETWORK_PEER: T = T::Obj(&[
    req("role", T::Enum(&super::explain::PEER_ROLES)),
    opt("address", T::Addr),
    opt("scope", T::Code(32)),
    opt("region", T::Name(16)),
    opt("country", T::Name(8)),
    opt("asn", ID),
    opt("direction", T::Enum(&super::explain::PEER_DIRECTIONS)),
    opt("transport", T::Code(16)),
    opt("ports", T::List(&PEER_PORT, super::explain::PEER_PORTS_MAX)),
    opt("local_port", T::Int(0, 65535)),
    opt("connections", COUNT),
    opt("bytes_out", COUNT),
    opt("bytes_in", COUNT),
    opt("packets_out", COUNT),
    opt("packets_in", COUNT),
    opt("duration_ms", COUNT),
    opt("states", T::List(&T::Name(24), super::explain::PEER_STATES_MAX)),
    opt("protocols", T::List(&T::Name(64), super::explain::PEER_PROTOCOLS_MAX)),
    opt("pid", ID),
    opt("uid", ID),
    opt(
        UNTRUSTED,
        T::Obj(&[
            opt("location", T::Text(super::explain::PLACE_MAX)),
            opt("as_org", T::Text(super::explain::PLACE_MAX)),
            opt("program", T::Text(super::explain::PEER_PROGRAM_MAX)),
            opt("exe", T::Text(super::explain::PROGRAM_MAX)),
        ]),
    ),
]);
pub(crate) const EXPLAIN_CONTEXT: T = T::Obj(&[
    opt(
        "package_log",
        T::Obj(&[
            req("window", T::Window),
            req("actions", T::List(&PACKAGE_ACTION, super::explain::ACTIONS_MAX)),
            opt("more", T::Int(1, BIG)),
            opt("left_out", T::Int(1, BIG)),
        ]),
    ),
    opt(
        "package_database",
        T::Obj(&[
            req("listed", T::Bool),
            opt("packages", T::Int(2, 1_000)),
            req("matches", T::Null(&T::Bool)),
            opt("check", T::Enum(&super::explain::PACKAGE_CHECKS)),
            opt(UNTRUSTED, T::Obj(&[req("package", T::Text(super::explain::PACKAGE_TEXT_MAX))])),
        ]),
    ),
    opt(
        "who",
        T::Obj(&[
            req("state", T::Enum(&super::explain::WHO_STATES)),
            opt("user_id", ID),
            opt("address", T::Addr),
            opt("program_note", T::Enum(&super::explain::PROGRAM_NOTES)),
            opt(
                UNTRUSTED,
                T::Obj(&[
                    opt("account", T::Account),
                    opt("program", T::Text(super::explain::PROGRAM_MAX)),
                    opt("session", T::Text(super::explain::SESSION_MAX)),
                ]),
            ),
        ]),
    ),
    opt("rhythm", T::Obj(&[req("every_seconds", T::Int(60, BIG)), req("for_seconds", COUNT), req("events", T::Int(2, 1_000))])),
    opt(
        "reply_shape",
        T::Obj(&[req("direction", T::Enum(&super::explain::DIRECTIONS)), req("reason", T::Enum(&super::explain::DIRECTION_REASONS))]),
    ),
    opt("gateway_title", T::Obj(&[req(UNTRUSTED, T::Obj(&[req("class_title", T::Text(super::explain::TITLE_MAX))]))])),
    opt(
        "gateway_ips",
        T::Obj(&[
            opt("risk", T::Enum(&super::explain::IPS_RISKS)),
            opt(
                UNTRUSTED,
                T::Obj(&[
                    opt("signature_name", T::Text(super::explain::IPS_NAME_MAX)),
                    opt("policy_name", T::Text(super::explain::IPS_NAME_MAX)),
                ]),
            ),
        ]),
    ),
    opt("network_peers", T::List(&NETWORK_PEER, super::explain::PEERS_MAX)),
    opt("network_peers_more", T::Int(1, BIG)),
    CUT,
    NON_ASCII,
]);

// ---------------------------------------------------------------------------------------------
// The check.
// ---------------------------------------------------------------------------------------------

fn chars_in(s: &str, max: usize, ok: impl Fn(u8) -> bool) -> bool {
    (1..=max).contains(&s.len()) && s.bytes().all(ok)
}

pub(crate) fn is_code(s: &str, max: usize) -> bool {
    chars_in(s, max, |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'+' | b'-'))
}

pub(crate) fn is_name(s: &str, max: usize) -> bool {
    chars_in(s, max, |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'+' | b'-'))
}

pub(crate) fn is_plain(s: &str, max: usize) -> bool {
    chars_in(s, max, |b| (b' '..=b'~').contains(&b)) && !s.starts_with(' ') && !s.ends_with(' ')
}

fn digits(s: &str, n: usize) -> Option<u32> {
    (s.len() == n && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten()
}

pub(crate) fn is_day(s: &str) -> bool {
    let p: Vec<&str> = s.split('-').collect();
    matches!(p.as_slice(), [y, m, d] if digits(y, 4).is_some()
        && digits(m, 2).is_some_and(|m| (1..=12).contains(&m))
        && digits(d, 2).is_some_and(|d| (1..=31).contains(&d)))
}

pub(crate) fn is_clock(s: &str) -> bool {
    let Some(s) = s.strip_suffix('Z') else { return false };
    let p: Vec<&str> = s.split(':').collect();
    matches!(p.as_slice(), [h, m, sec] if digits(h, 2).is_some_and(|h| h < 24)
        && digits(m, 2).is_some_and(|m| m < 60)
        && digits(sec, 2).is_some_and(|s| s < 61))
}

/// `YYYY-MM-DDTHH:MM:SSZ`.
pub(crate) fn is_time(s: &str) -> bool {
    s.split_once('T').is_some_and(|(day, clock)| is_day(day) && is_clock(clock))
}

pub(crate) fn is_rel(s: &str) -> bool {
    let Some(rest) = s.strip_prefix(['+', '-']) else { return false };
    if rest.is_empty() || rest.len() > 16 {
        return false;
    }
    // Units in order h, m, s, each once, each with 1 to 6 digits.
    let mut units = ['h', 'm', 's'].iter();
    let mut number = 0usize;
    for c in rest.chars() {
        if c.is_ascii_digit() {
            number += 1;
            if number > 6 {
                return false;
            }
        } else {
            if number == 0 || !units.by_ref().any(|u| *u == c) {
                return false;
            }
            number = 0;
        }
    }
    number == 0
}

pub(crate) fn is_window(s: &str) -> bool {
    s.split_once("..")
        .is_some_and(|(a, b)| (is_rel(a) && is_rel(b)) || (is_clock(a) && is_clock(b)) || (is_time(a) && is_time(b)))
}

fn is_addr(s: &str) -> bool {
    s.len() <= 45 && s.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.to_string() == s)
}

/// Check `value` against `t`. `untrusted` is true inside a member named `untrusted`.
pub(crate) fn check(value: &Value, t: &T, untrusted: bool) -> AiResult<()> {
    let bad = "invalid_evidence_member";
    match t {
        T::Code(n) => ensure(value.as_str().is_some_and(|s| is_code(s, *n)), bad),
        T::Name(n) => ensure(value.as_str().is_some_and(|s| is_name(s, *n)), bad),
        T::Plain(n) => ensure(value.as_str().is_some_and(|s| is_plain(s, *n)), bad),
        T::Text(n) => {
            ensure(untrusted, "free_text_outside_untrusted")?;
            ensure(value.as_str().is_some_and(|s| super::clean::shown_text_ok(s, *n)), "invalid_untrusted_text")
        }
        T::Account => {
            ensure(untrusted, "free_text_outside_untrusted")?;
            ensure(value.as_str().is_some_and(super::clean::account_value_ok), "invalid_untrusted_text")
        }
        T::Int(lo, hi) => ensure(value.as_i64().is_some_and(|n| (*lo..=*hi).contains(&n)), bad),
        T::Bool => ensure(value.as_bool().is_some(), bad),
        T::True => ensure(value.as_bool() == Some(true), bad),
        T::Addr => ensure(value.as_str().is_some_and(is_addr), bad),
        T::Day => ensure(value.as_str().is_some_and(is_day), bad),
        T::Clock => ensure(value.as_str().is_some_and(|s| is_time(s) || is_clock(s)), bad),
        T::Rel => ensure(value.as_str().is_some_and(is_rel), bad),
        T::Window => ensure(value.as_str().is_some_and(is_window), bad),
        T::Enum(words) => ensure(value.as_str().is_some_and(|s| words.contains(&s)), bad),
        T::Null(inner) => {
            if value.is_null() {
                Ok(())
            } else {
                check(value, inner, untrusted)
            }
        }
        T::List(inner, max) => {
            let items = value.as_array().ok_or(AiError::rejected(bad))?;
            ensure(items.len() <= *max, bad)?;
            items.iter().try_for_each(|v| check(v, inner, untrusted))
        }
        T::Dict(key, inner, max) => {
            let map = value.as_object().ok_or(AiError::rejected(bad))?;
            ensure(map.len() <= *max, bad)?;
            for (k, v) in map {
                check(&Value::from(k.as_str()), key, untrusted)?;
                check(v, inner, untrusted)?;
            }
            Ok(())
        }
        T::Obj(fields) => check_object(value.as_object().ok_or(AiError::rejected(bad))?, fields, untrusted),
    }
}

fn check_object(map: &Map, fields: &[F], untrusted: bool) -> AiResult<()> {
    ensure(map.keys().all(|k| fields.iter().any(|f| f.name == k)), "unexpected_evidence_member")?;
    for f in fields {
        match map.get(f.name) {
            None => ensure(!f.required, "missing_evidence_member")?,
            Some(v) => check(v, &f.t, untrusted || f.name == UNTRUSTED)?,
        }
    }
    Ok(())
}

/// Every table, for the test that walks them.
#[cfg(test)]
pub(crate) const ALL: [(&str, T); 17] = [
    ("login", LOGIN),
    ("privilege_change", PRIVILEGE_CHANGE),
    ("program_start", PROGRAM_START),
    ("file_change", FILE_CHANGE),
    ("log_line", LOG_LINE),
    ("flow_alert", FLOW_ALERT),
    ("gateway_event", GATEWAY_EVENT),
    ("storage_audit", STORAGE_AUDIT),
    ("imported_alert", IMPORTED_ALERT),
    ("case_members", CASE_MEMBERS),
    ("baseline_context", BASELINE_CONTEXT),
    ("history_context", HISTORY_CONTEXT),
    ("nearby_context", NEARBY_CONTEXT),
    ("network_context", NETWORK_CONTEXT),
    ("dns_context", DNS_CONTEXT),
    ("explain_context", EXPLAIN_CONTEXT),
    ("rules_context", RULES_CONTEXT),
];

#[cfg(test)]
mod tests {
    use super::*;

    /// No table allows free text anywhere but under a member named `untrusted`.
    #[test]
    fn free_text_is_only_ever_under_untrusted() {
        fn walk(t: &T, under: bool, path: &str) {
            match t {
                T::Text(_) | T::Account => assert!(under, "{path}"),
                T::List(inner, _) | T::Null(inner) => walk(inner, under, path),
                T::Dict(key, inner, _) => {
                    walk(key, under, path);
                    walk(inner, under, path);
                }
                T::Obj(fields) => {
                    for f in *fields {
                        walk(&f.t, under || f.name == UNTRUSTED, &format!("{path}.{}", f.name));
                    }
                }
                _ => {}
            }
        }
        for (name, t) in ALL {
            walk(&t, false, name);
        }
    }

    #[test]
    fn the_fixed_forms_take_what_they_should_and_nothing_else() {
        assert!(is_time("2026-11-02T07:15:04Z") && !is_time("2026-11-02 07:15:04") && !is_time("2026-13-02T07:15:04Z"));
        assert!(is_clock("07:15:04Z") && !is_clock("7:15:04Z") && !is_clock("07:15:04"));
        assert!(is_day("2026-09-20") && !is_day("2026-9-20"));
        for ok in ["+0s", "-4m25s", "+1h2m3s", "-15m", "+5m"] {
            assert!(is_rel(ok), "{ok}");
        }
        for bad in ["0s", "+", "+s", "+4s25m", "+4m4m", "+1d", "-1234567s"] {
            assert!(!is_rel(bad), "{bad}");
        }
        assert!(is_window("-15m..+5m") && is_window("14:00:10Z..14:30:10Z") && !is_window("-15m..14:30:10Z"));
        assert!(is_window("2026-11-02T22:00:00Z..2026-11-03T02:00:00Z") && !is_window("2026-11-02T22:00:00Z..02:00:00Z"));
        assert!(is_addr("192.0.2.10") && is_addr("2001:db8::1") && !is_addr("2001:DB8::1") && !is_addr("host"));
        assert!(is_code("would_close", 40) && !is_code("Would close", 40));
        assert!(is_name("5402", 32) && is_name("-rw-r--r--", 16) && !is_name("a b", 16));
        assert!(is_plain("Sudo was used.", 120) && !is_plain(" lead", 120) && !is_plain("tab\there", 120));
    }

    #[test]
    fn text_outside_untrusted_is_refused_even_when_a_table_would_allow_it() {
        let value = Value::from("anything at all");
        assert_eq!(check(&value, &T::Text(40), false).unwrap_err().code(), "free_text_outside_untrusted");
        assert!(check(&value, &T::Text(40), true).is_ok());
        assert_eq!(check(&Value::from("a\u{7}b"), &T::Text(40), true).unwrap_err().code(), "invalid_untrusted_text");
    }
}
