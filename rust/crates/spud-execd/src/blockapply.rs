//! `spud-block-apply`: the root oneshot that applies Stage A3 `BlockAddress` on one ordinary
//! machine (`spud_response::auto::ActionClass::BlockAddress`), fed from a root-only spool.
//!
//! **Why it exists.** An ordinary machine has no program allowed to change its own firewall:
//! the sensor has no such right by design, and [`crate::hostblock`] is meant for an executor
//! that already holds it. This is the "small separate applier" the Stage A3 plan asks for. It
//! runs as root only when a request file appears, handles every request once, and exits.
//!
//! **The one nftables object it owns.** `table inet spudguard_block`: one set `v4`
//! (`type ipv4_addr; flags timeout; timeout 900s; size 64;`) and one input chain with one rule,
//! `ip saddr @v4 counter drop`. It creates the table if absent and never changes its shape. It
//! never lists, flushes, changes or deletes any other table: the only commands it can run are
//! fixed here ([`validate_spec`]), and the only variable in any of them is a typed IPv4
//! address. A table of that name with any other shape (including the one [`crate::hostblock`]
//! makes) is refused and left alone. The script goes to `nft -f -` on stdin; there is no shell.
//!
//! **How a block ends.** The element carries its own kernel timeout (at most 900 s), and the set
//! carries a 900 s default, so even an element added by hand without one ends by itself. The
//! applier exits after adding it. Killing every SpudGuard program cannot keep or extend a block.
//!
//! **The spool** ([`SPOOL_DIR`]). One directory, `root:root`, mode `0700`, every ancestor
//! root-owned and not group- or world-writable. Writers put a hidden `.name.tmp` and rename it to
//! `name.req`. The applier refuses the whole spool if the directory is a symlink, not owned by
//! root or its mode is not exactly `0700`. Each request file must be a regular file (checked
//! before it is opened) opened with `O_NOFOLLOW`, owned `root:root`, mode exactly `0600`, one
//! link, at most [`MAX_REQUEST_BYTES`], and exactly one line. A block request is read, removed,
//! and only then acted on, so it is never acted on twice. An unblock request is removed only
//! after the unblock is done (or the table is found in a shape it must not touch), so a crash or
//! a passing nft failure leaves it for the next run ([`run_spool`]). Refused files are removed
//! too, and a stray `*.req` directory is removed (empty) or moved to a hidden name, so the spool
//! cannot jam and the path unit cannot loop on it.
//!
//! **Two requests exist** ([`Request`]):
//! - `block`: a standing authorisation ([`spud_response::auto::standing`]), verified with the
//!   pinned automation keys exactly as every other executor does: switch, canonical parse,
//!   Ed25519 `verify_strict` in its own namespace, trusted time, 90-second window, single-use id
//!   (burned in a durable journal before anything else can refuse), class, this machine, 60 to
//!   900 seconds, compiled address refusals.
//! - `unblock`: unsigned, one address. It can only remove an element from `v4`, so it can only
//!   shorten a block. It is accepted only from the same spool under the same file checks, so
//!   nobody without root can send one.
//!
//! **Refusals, compiled in and checked before the firewall changes** ([`refuse_address`]):
//! private, loopback, link-local, shared (carrier-grade NAT and tailnets), multicast,
//! documentation, unspecified, broadcast and the other reserved blocks; the site's never-file
//! (gateways, name servers, time sources, notification route, management networks, approved
//! machines, site networks); the gateways from the routing table and the name servers from the
//! resolver file; every address with a live **authenticated** session at apply time: the login
//! records (`/run/utmp`, IPv4 and IPv4-mapped IPv6) and systemd-logind's session files
//! ([`read_logind_sessions`], which also cover `ssh host cmd` and `ssh -N` sessions with no
//! terminal). A bare TCP connection to the SSH port is **not** a session: anyone can hold one
//! open before authenticating, so counting it would let an attacker exempt itself. A list that
//! cannot be read refuses every address. Then the daily caps ([`DayCaps`]): one block per machine
//! per UTC day and a local ceiling of two per day, charged before the effect (the table's own
//! creation included), durable, never refunded; and one block in force at a time.
//!
//! **A crash or restart at any point** can lose a request, never repeat one. The single-use id
//! is on disk before anything else can refuse, the day's slot is on disk before the first
//! firewall change, and what is in force is always read from the kernel, never remembered. An
//! add whose result is not certain (nft timed out, or the read-back is not exactly the one
//! element asked for, still counting down) is taken out again; when that cannot be shown
//! either, the code is [`MAY_BE_IN_FORCE`] and the kernel timeout is what ends it.
//!
//! **A clock that steps** cannot widen anything. The kernel's timeout does not follow the wall
//! clock. The clock is read again for every block ([`BlockState::read_now`]), so a request that
//! ran out while the run was busy is refused, and so is every block once the clock has gone
//! back, or on further than [`MAX_RUN_SECONDS`], since the run read its facts. A day cap is never
//! lost to a wrong clock: a day earlier than one already charged is refused, and the newest
//! charged day is never pruned ([`DayCaps`]).
//!
//! **Broken state never stops an unblock.** The state directory, the single-use journal, the day
//! caps and the clock are needed only by blocks ([`Context::state`]); when any of them fails,
//! every block is refused with that failure's code and every unblock still runs.
//!
//! **Not here:** IPv6, ranges, ports, any other table, any network of its own, any setting that
//! loosens a refusal or a cap.

use crate::breaker_gate::{BreakerGate, Reading};
use crate::circuit_breaker::{ContainmentClass, ContainmentOutcome};
use crate::cmd::{CommandBackend, CommandSpec, Program};
use crate::hostblock;
use base64::Engine as _;
use nix::libc::{O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK};
use spud_proto::types::{SignatureAlg, SignatureEnvelope};
use spud_proto::{Rejected, Sha256Hex, Value};
use spud_response::admission::NonceLedger;
use spud_response::auto::address::{self, SiteAddresses};
use spud_response::auto::standing::{self, AdmittedAction, ExecutorRole, StandingKeyring, StandingManifest, Switch};
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Table family.
pub const FAMILY: &str = "inet";
/// Table name.
pub const TABLE: &str = "spudguard_block";
/// Set name.
pub const SET: &str = "v4";
/// Chain name.
pub const CHAIN: &str = "input";
/// Chain priority (just before the usual filter priority).
pub const PRIORITY: i64 = -10;
/// Room in the set.
pub const SET_SIZE: u64 = 64;
/// The set's default element timeout, and the longest block, compiled.
pub const SET_TIMEOUT_SECONDS: u32 = 900;
/// The owner's switch for the circuit breaker ([`read_breaker`]).
pub const BREAKER_PATH: &str = "/etc/spudguard/block-breaker";
/// The spool.
pub const SPOOL_DIR: &str = "/var/spool/spud-block";
/// The applier's state (single-use ids and day caps), root-only.
pub const STATE_DIR: &str = "/var/lib/spud-block";
/// This machine's identity as the manager names it (one token, root-owned file).
pub const MACHINE_PATH: &str = "/etc/spudguard/block-machine";
/// Present when the clock is synchronised (systemd-timesyncd's marker, owned by root or by
/// [`TIMESYNC_USER`]; see [`time_marker_trusted`]).
pub const TIME_SYNC_MARKER: &str = "/run/systemd/timesync/synchronized";
/// The run-time directory the marker lives under.
pub const RUN_DIR: &str = "/run";
/// The account systemd-timesyncd runs as; it owns its marker directory and the marker.
pub const TIMESYNC_USER: &str = "systemd-timesync";
/// timesyncd touches the marker at every successful sync; an older one is not trusted.
pub const TIME_SYNC_MAX_AGE_SECONDS: i64 = 86_400;
/// A marker this far in the future (or more) is not trusted either.
const TIME_SYNC_FUTURE_SLACK_SECONDS: i64 = 300;
/// systemd-logind's session files (one per session, written after PAM authentication).
pub const LOGIND_SESSIONS_DIR: &str = "/run/systemd/sessions";
/// Most entries looked at in the logind session directory; more refuses every address.
pub const MAX_SESSION_ENTRIES: usize = 4096;
/// Largest logind session file read.
pub const MAX_SESSION_BYTES: usize = 16 * 1024;
/// Largest `/etc/resolv.conf` read.
pub const MAX_RESOLV_BYTES: usize = 64 * 1024;
/// Largest `/proc/net/route` read.
pub const MAX_ROUTE_BYTES: usize = 1024 * 1024;
/// Largest `/run/utmp` read (the same bound [`hostblock::parse_utmp`] accepts).
pub const MAX_UTMP_BYTES: usize = hostblock::UTMP_RECORD * 4096;
/// How long a run that kept an unblock for retry waits before it exits, so the path unit
/// (`TriggerLimitBurst=20` in 10 s) retries at most every two seconds instead of looping.
pub const RETRY_BACKOFF_MS: u64 = 2_000;
/// Largest request file.
pub const MAX_REQUEST_BYTES: usize = 8192;
/// Most request files handled in one run; the rest wait for the next run.
pub const MAX_REQUESTS_PER_RUN: usize = 16;
/// Most directory entries looked at in one run. Far more than the requests handled: what a
/// writer left behind (hidden and temporary files) must not hide a request, least of all an
/// unblock.
pub const MAX_SPOOL_ENTRIES: usize = 65_536;
/// Blocks per machine per UTC day.
pub const HOST_PER_DAY: u32 = 1;
/// Local ceiling per UTC day (the lab-wide figure; the manager's ledger holds the lab-wide
/// count, because only it sees every machine).
pub const LAB_PER_DAY: u32 = 2;
/// First word of every request line.
pub const REQUEST_SCHEMA: &str = "spudguard.block-request.v1";
/// Largest nft output read.
pub const MAX_NFT_OUTPUT: usize = 256 * 1024;
const NFT_TIMEOUT_MS: u32 = 5_000;
/// Longest a run may have been going when it applies a block: the never-list, the live sessions
/// and the time check are read once, at its start.
pub const MAX_RUN_SECONDS: i64 = 30;
/// The code for a block that failed after the add was sent and could not be shown to be out of
/// the firewall again. Its kernel timeout still ends it.
pub const MAY_BE_IN_FORCE: &str = "block_may_be_in_force";

const ARGV_APPLY: [&str; 2] = ["-f", "-"];
const ARGV_TABLES: [&str; 3] = ["-j", "list", "tables"];
const ARGV_TABLE: [&str; 5] = ["-j", "list", "table", FAMILY, TABLE];

// ---- The fixed nft scripts ----

/// The script that creates the table. `create table` fails if a table of that name exists, so
/// two creators cannot both succeed; the whole script is one kernel transaction.
pub fn create_script() -> String {
    format!(
        "create table {FAMILY} {TABLE}\n\
         add set {FAMILY} {TABLE} {SET} {{ type ipv4_addr; flags timeout; timeout {SET_TIMEOUT_SECONDS}s; size {SET_SIZE}; }}\n\
         add chain {FAMILY} {TABLE} {CHAIN} {{ type filter hook input priority {PRIORITY}; policy accept; }}\n\
         add rule {FAMILY} {TABLE} {CHAIN} ip saddr @{SET} counter drop\n"
    )
}

/// The script that adds one element with its own timeout.
pub fn add_script(addr: Ipv4Addr, seconds: u32) -> String {
    format!("add element {FAMILY} {TABLE} {SET} {{ {addr} timeout {seconds}s }}\n")
}

/// The script that removes one element.
pub fn delete_script(addr: Ipv4Addr) -> String {
    format!("delete element {FAMILY} {TABLE} {SET} {{ {addr} }}\n")
}

/// Exactly one of the compiled scripts: the table creation, or one element added (timeout 1 to
/// [`SET_TIMEOUT_SECONDS`]) or deleted. Nothing else, byte for byte. No `flush`, no other table.
fn script_allowed(stdin: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(stdin) else { return false };
    if text == create_script() {
        return true;
    }
    let add = format!("add element {FAMILY} {TABLE} {SET} {{ ");
    let del = format!("delete element {FAMILY} {TABLE} {SET} {{ ");
    if let Some(rest) = text.strip_prefix(&add).and_then(|r| r.strip_suffix(" }\n")) {
        let mut p = rest.split(' ');
        let (Some(a), Some("timeout"), Some(t), None) = (p.next(), p.next(), p.next(), p.next()) else { return false };
        let Some(addr) = address::parse_strict(a) else { return false };
        let Some(secs) = t.strip_suffix('s').and_then(|n| n.parse::<u32>().ok()) else { return false };
        return (1..=SET_TIMEOUT_SECONDS).contains(&secs) && text == add_script(addr, secs);
    }
    if let Some(rest) = text.strip_prefix(&del).and_then(|r| r.strip_suffix(" }\n")) {
        return address::parse_strict(rest).is_some_and(|addr| text == delete_script(addr));
    }
    false
}

/// The spec check shared by the real runner and the tests.
pub fn validate_spec(s: &CommandSpec) -> Result<(), Rejected> {
    let argv: Vec<&str> = s.argv.iter().map(String::as_str).collect();
    let ok = s.program == Program::Nft
        && (1..=10_000).contains(&s.timeout_ms)
        && s.max_output > 0
        && s.max_output <= MAX_NFT_OUTPUT
        && ((argv == ARGV_APPLY && script_allowed(&s.stdin))
            || ((argv == ARGV_TABLES || argv == ARGV_TABLE) && s.stdin.is_empty()));
    if ok { Ok(()) } else { Err(Rejected::new("process_spec_refused")) }
}

/// Runs only the fixed applier commands with the real nft (bounded, reaped, no shell, empty
/// environment). Any other command is refused before a process starts.
pub struct BlockNftProcess;

impl CommandBackend for BlockNftProcess {
    fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
        validate_spec(spec)?;
        crate::process::run(Path::new(crate::paths::NFT), spec)
    }
}

fn run(backend: &mut dyn CommandBackend, argv: &[&str], stdin: Vec<u8>) -> Result<Vec<u8>, Rejected> {
    let s = CommandSpec {
        program: Program::Nft,
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        stdin,
        timeout_ms: NFT_TIMEOUT_MS,
        max_output: MAX_NFT_OUTPUT,
    };
    validate_spec(&s)?;
    backend.execute(&s)
}

// ---- Reading the table back ----

fn bad() -> Rejected {
    Rejected::new("block_table_unexpected")
}

fn parse_output(raw: &[u8]) -> Result<Vec<Value>, Rejected> {
    let v = spud_proto::strict::parse(raw, &spud_proto::strict::Limits::with_max_bytes(MAX_NFT_OUTPUT))
        .map_err(|_| Rejected::new("nft_output_unreadable"))?;
    let items = v.get("nftables").and_then(Value::as_array).ok_or(Rejected::new("nft_output_unreadable"))?;
    Ok(items.clone())
}

fn only_keys(v: &Value, allowed: &[&str]) -> Result<(), Rejected> {
    let o = v.as_object().ok_or_else(bad)?;
    if o.keys().all(|k| allowed.contains(&k.as_str())) { Ok(()) } else { Err(bad()) }
}

fn str_is(v: &Value, key: &str, want: &str) -> bool {
    v.get(key).and_then(Value::as_str) == Some(want)
}

/// One element of `v4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Element {
    /// Address.
    pub address: Ipv4Addr,
    /// Its timeout in seconds (its own, or the set's default when nft omits it).
    pub timeout: u64,
    /// Seconds left (0 when nft prints none: its last moment, or an element that never ends).
    pub expires: u64,
}

/// What the table holds now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableState {
    /// The elements in force.
    pub elements: Vec<Element>,
    /// Packets the drop rule has counted.
    pub dropped_packets: u64,
}

/// Parse `nft -j list table inet spudguard_block`, refusing any shape other than exactly the one
/// [`create_script`] makes.
pub fn parse_table(raw: &[u8]) -> Result<TableState, Rejected> {
    let (mut tables, mut chains, mut sets, mut rules) = (0, 0, 0, 0);
    let mut elements = Vec::new();
    let mut dropped_packets = 0;
    let expected_expr = spud_proto::strict::parse(
        br#"[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@v4"}},{"counter":null},{"drop":null}]"#,
        &spud_proto::strict::Limits::MANIFEST,
    )
    .map_err(|_| bad())?;
    for item in parse_output(raw)? {
        let o = item.as_object().ok_or_else(bad)?;
        if o.len() != 1 {
            return Err(bad());
        }
        if item.get("metainfo").is_some() {
            continue;
        }
        if let Some(t) = item.get("table") {
            only_keys(t, &["family", "name", "handle"])?;
            if !(str_is(t, "family", FAMILY) && str_is(t, "name", TABLE)) {
                return Err(bad());
            }
            tables += 1;
        } else if let Some(c) = item.get("chain") {
            only_keys(c, &["family", "table", "name", "handle", "type", "hook", "prio", "policy"])?;
            if !(str_is(c, "family", FAMILY)
                && str_is(c, "table", TABLE)
                && str_is(c, "name", CHAIN)
                && str_is(c, "type", "filter")
                && str_is(c, "hook", "input")
                && str_is(c, "policy", "accept")
                && c.get("prio").and_then(Value::as_i64) == Some(PRIORITY))
            {
                return Err(bad());
            }
            chains += 1;
        } else if let Some(s) = item.get("set") {
            only_keys(s, &["family", "name", "table", "type", "handle", "size", "count", "flags", "timeout", "elem"])?;
            let flags = s.get("flags").and_then(Value::as_array).ok_or_else(bad)?;
            let default_timeout = u64::from(SET_TIMEOUT_SECONDS);
            if !(str_is(s, "family", FAMILY)
                && str_is(s, "table", TABLE)
                && str_is(s, "name", SET)
                && str_is(s, "type", "ipv4_addr")
                && s.get("size").and_then(Value::as_u64) == Some(SET_SIZE)
                && s.get("timeout").and_then(Value::as_u64) == Some(default_timeout)
                && flags.len() == 1
                && flags.first().and_then(Value::as_str) == Some("timeout"))
            {
                return Err(bad());
            }
            if let Some(list) = s.get("elem") {
                for e in list.as_array().ok_or_else(bad)? {
                    only_keys(e, &["elem"])?;
                    let inner = e.get("elem").ok_or_else(bad)?;
                    only_keys(inner, &["val", "timeout", "expires"])?;
                    let addr =
                        inner.get("val").and_then(Value::as_str).and_then(address::parse_strict).ok_or_else(bad)?;
                    let timeout = match inner.get("timeout") {
                        Some(t) => t.as_u64().ok_or_else(bad)?,
                        None => default_timeout,
                    };
                    let expires = inner.get("expires").and_then(Value::as_u64).unwrap_or(0);
                    if timeout == 0 || timeout > default_timeout || expires > timeout {
                        return Err(bad());
                    }
                    // The kernel can hold neither of these; output that says so is not our set.
                    if elements.len() as u64 >= SET_SIZE || elements.iter().any(|e: &Element| e.address == addr) {
                        return Err(bad());
                    }
                    elements.push(Element { address: addr, timeout, expires });
                }
            }
            sets += 1;
        } else if let Some(r) = item.get("rule") {
            only_keys(r, &["family", "table", "chain", "handle", "expr"])?;
            if !(str_is(r, "family", FAMILY) && str_is(r, "table", TABLE) && str_is(r, "chain", CHAIN)) {
                return Err(bad());
            }
            // The counter's numbers move; compare the shape with them taken out.
            let expr = r.get("expr").and_then(Value::as_array).ok_or_else(bad)?;
            let mut shape = Vec::with_capacity(expr.len());
            for x in expr {
                if let Some(c) = x.get("counter") {
                    only_keys(x, &["counter"])?;
                    only_keys(c, &["packets", "bytes"])?;
                    dropped_packets = c.get("packets").and_then(Value::as_u64).ok_or_else(bad)?;
                    c.get("bytes").and_then(Value::as_u64).ok_or_else(bad)?;
                    shape.push(
                        spud_proto::strict::parse(br#"{"counter":null}"#, &spud_proto::strict::Limits::MANIFEST)
                            .map_err(|_| bad())?,
                    );
                } else {
                    shape.push(x.clone());
                }
            }
            if Value::Array(shape) != expected_expr {
                return Err(bad());
            }
            rules += 1;
        } else {
            return Err(bad());
        }
    }
    if (tables, chains, sets, rules) != (1, 1, 1, 1) {
        return Err(bad());
    }
    Ok(TableState { elements, dropped_packets })
}

/// Create the table if absent, then read it back and check its exact shape.
pub fn ensure_table(backend: &mut dyn CommandBackend) -> Result<TableState, Rejected> {
    match find_table(backend)? {
        Some(t) => Ok(t),
        None => create_table(backend),
    }
}

/// The table as it is (it must have exactly our shape), or `None` when there is none. Changes
/// nothing.
pub fn find_table(backend: &mut dyn CommandBackend) -> Result<Option<TableState>, Rejected> {
    if !hostblock::parse_table_present(&run(backend, &ARGV_TABLES, Vec::new())?)? {
        return Ok(None);
    }
    read_table(backend).map(Some)
}

fn create_table(backend: &mut dyn CommandBackend) -> Result<TableState, Rejected> {
    run(backend, &ARGV_APPLY, create_script().into_bytes())?;
    read_table(backend)
}

/// Read the table (it must exist and have exactly our shape).
pub fn read_table(backend: &mut dyn CommandBackend) -> Result<TableState, Rejected> {
    parse_table(&run(backend, &ARGV_TABLE, Vec::new())?)
}

// ---- Refusals ----

const DOCUMENTATION: [([u8; 4], u8); 3] = [([192, 0, 2, 0], 24), ([198, 51, 100, 0], 24), ([203, 0, 113, 0], 24)];

/// The applier's compiled refusal: every range [`address::compiled_refusal`] refuses, plus the
/// three documentation networks. No setting changes it.
pub fn compiled_refusal(addr: Ipv4Addr) -> Option<&'static str> {
    if let Some(r) = address::compiled_refusal(addr) {
        return Some(r.code());
    }
    let doc = DOCUMENTATION
        .iter()
        .any(|(n, p)| ipnet::Ipv4Net::new(Ipv4Addr::from(*n), *p).is_ok_and(|net| net.contains(&addr)));
    if doc || addr.is_broadcast() || addr.is_unspecified() {
        return Some("address_documentation_or_special");
    }
    None
}

/// Every refusal for an address on this machine: compiled ranges, then every never-list.
pub fn refuse_address(addr: Ipv4Addr, never: &SiteAddresses) -> Result<(), Rejected> {
    if let Some(code) = compiled_refusal(addr) {
        return Err(Rejected::new(code));
    }
    address::check(addr, never).map_err(|r| Rejected::new(r.code()))
}

// ---- Authenticated sessions ----

const UTMP_USER_PROCESS: i16 = 7;

fn sessions_unreadable() -> Rejected {
    Rejected::new("login_sessions_unreadable")
}

/// An IPv4 address from a session's remote host text: dotted IPv4, or IPv4-mapped IPv6
/// (`::ffff:a.b.c.d`, an IPv6 zone suffix ignored). `Ok(None)` for a plain IPv6 peer (this
/// applier blocks IPv4 only, so it cannot hit one); `Err` for anything else (a host name).
pub fn session_host_v4(host: &str) -> Result<Option<Ipv4Addr>, Rejected> {
    if let Ok(a) = host.parse::<Ipv4Addr>() {
        return Ok(Some(a));
    }
    let bare = host.split_once('%').map_or(host, |(a, _)| a);
    match bare.parse::<std::net::Ipv6Addr>() {
        Ok(v6) => Ok(v6.to_ipv4_mapped()),
        Err(_) => Err(sessions_unreadable()),
    }
}

/// The IPv4-mapped IPv6 remote addresses of login records (`::ffff:a.b.c.d` in `ut_addr_v6` or
/// in `ut_host`). [`hostblock::parse_utmp`] reads the plain IPv4 ones; [`hostblock::local_never_list`] uses both.
/// A file whose length is not a whole number of records is refused.
pub fn parse_utmp_mapped(raw: &[u8]) -> Result<Vec<Ipv4Addr>, Rejected> {
    let rec_len = hostblock::UTMP_RECORD;
    if !raw.len().is_multiple_of(rec_len) || raw.len() > MAX_UTMP_BYTES {
        return Err(Rejected::new("login_records_unreadable"));
    }
    let mut out = Vec::new();
    for rec in raw.chunks_exact(rec_len) {
        let kind = rec.get(0..2).and_then(|b| b.try_into().ok()).map(i16::from_ne_bytes);
        if kind != Some(UTMP_USER_PROCESS) {
            continue;
        }
        let mut push = |a: Ipv4Addr| {
            if !a.is_unspecified() && !out.contains(&a) {
                out.push(a);
            }
        };
        if let Some(v6) = rec.get(348..364).and_then(|b| <[u8; 16]>::try_from(b).ok())
            && let Some(a) = std::net::Ipv6Addr::from(v6).to_ipv4_mapped()
        {
            push(a);
        }
        if let Some(host) = rec.get(76..332) {
            let end = host.iter().position(|b| *b == 0).unwrap_or(host.len());
            if let Some(h) = host.get(..end).and_then(|h| std::str::from_utf8(h).ok())
                && let Ok(v6) = h.split_once('%').map_or(h, |(a, _)| a).parse::<std::net::Ipv6Addr>()
                && let Some(a) = v6.to_ipv4_mapped()
            {
                push(a);
            }
        }
    }
    Ok(out)
}

/// One systemd-logind session file (`KEY=value` lines). `Ok(Some(addr))` for a remote session
/// whose host is IPv4 or IPv4-mapped IPv6; `Ok(None)` for a local session (`REMOTE` false) or a
/// plain IPv6 peer; `Err` when the file is malformed or a remote session's host cannot be read
/// as an address (then nobody's session could be protected, so every address is refused).
pub fn parse_logind_session(text: &str) -> Result<Option<Ipv4Addr>, Rejected> {
    let (mut remote, mut host) = (None, None);
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or_else(sessions_unreadable)?;
        let slot = match k {
            "REMOTE" => &mut remote,
            "REMOTE_HOST" => &mut host,
            _ => continue,
        };
        if slot.replace(v).is_some() {
            return Err(sessions_unreadable());
        }
    }
    let is_remote = match remote {
        Some("1" | "yes" | "y" | "true" | "t" | "on") => true,
        Some("0" | "no" | "n" | "false" | "f" | "off") => false,
        Some(_) => return Err(sessions_unreadable()),
        // An old writer without the flag: a remote host still means a remote session.
        None => host.is_some_and(|h| !h.is_empty()),
    };
    if !is_remote {
        return Ok(None);
    }
    match host {
        Some(h) if !h.is_empty() => session_host_v4(h),
        _ => Err(sessions_unreadable()),
    }
}

/// The remote IPv4 peers of every systemd-logind session. logind writes one file per session
/// only after PAM has authenticated it, so a connection that never logs in is not here. The
/// directory must be a real directory owned by `owner` (root in production, [`Custody`] in the
/// tests) and not group- or world-writable; it cannot be read (or is missing) → `Err`, which
/// refuses every address. Hidden names (logind's temporary files), `*.ref` FIFOs, directories
/// and other non-regular entries are skipped; a session file that ends between the listing and
/// the read is skipped; any other regular file must be owned by `owner`, not group- or
/// world-writable, at most [`MAX_SESSION_BYTES`], and parse ([`parse_logind_session`]).
pub fn read_logind_sessions(dir: &Path, owner: u32) -> Result<Vec<Ipv4Addr>, Rejected> {
    let m = std::fs::symlink_metadata(dir).map_err(|_| sessions_unreadable())?;
    if m.file_type().is_symlink() || !m.is_dir() || m.uid() != owner || m.mode() & 0o022 != 0 {
        return Err(sessions_unreadable());
    }
    let mut out = Vec::new();
    for (i, e) in std::fs::read_dir(dir).map_err(|_| sessions_unreadable())?.enumerate() {
        if i >= MAX_SESSION_ENTRIES {
            return Err(sessions_unreadable());
        }
        let e = e.map_err(|_| sessions_unreadable())?;
        let name = e.file_name();
        let Some(name) = name.to_str() else { return Err(sessions_unreadable()) };
        if name.starts_with('.') || name.ends_with(".ref") {
            continue;
        }
        let path = e.path();
        let lm = match std::fs::symlink_metadata(&path) {
            Ok(lm) => lm,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(sessions_unreadable()),
        };
        if !lm.file_type().is_file() {
            continue;
        }
        let file = match std::fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC).open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(sessions_unreadable()),
        };
        let fm = file.metadata().map_err(|_| sessions_unreadable())?;
        if !fm.is_file()
            || fm.uid() != owner
            || fm.mode() & 0o022 != 0
            || fm.ino() != lm.ino()
            || fm.dev() != lm.dev()
            || fm.len() > MAX_SESSION_BYTES as u64
        {
            return Err(sessions_unreadable());
        }
        let mut raw = Vec::new();
        file.take(MAX_SESSION_BYTES as u64 + 1).read_to_end(&mut raw).map_err(|_| sessions_unreadable())?;
        if raw.len() > MAX_SESSION_BYTES {
            return Err(sessions_unreadable());
        }
        let text = std::str::from_utf8(&raw).map_err(|_| sessions_unreadable())?;
        if let Some(a) = parse_logind_session(text)?
            && !a.is_unspecified()
            && !out.contains(&a)
        {
            out.push(a);
        }
    }
    Ok(out)
}

/// What this machine knows at apply time, each part as read (an error means unreadable).
pub struct LocalFacts<'a> {
    /// The site's never-file.
    pub never_file: Result<&'a str, Rejected>,
    /// The resolver file.
    pub resolv_conf: Result<&'a str, Rejected>,
    /// `/proc/net/route`.
    pub proc_route: Result<&'a str, Rejected>,
    /// `/run/utmp`.
    pub utmp: Result<&'a [u8], Rejected>,
    /// The remote peers of authenticated logind sessions ([`read_logind_sessions`]).
    pub logind: Result<Vec<Ipv4Addr>, Rejected>,
}

/// This machine's never-list: [`hostblock::local_never_list`] (never-file, routing table,
/// resolver, login records' peers) plus the logind sessions' peers. Only authenticated sessions count. Any part that cannot be read
/// leaves its list "not supplied", which refuses every address.
pub fn never_list(f: LocalFacts<'_>) -> SiteAddresses {
    let mut s = hostblock::local_never_list(f.never_file, f.resolv_conf, f.proc_route, f.utmp);
    match (s.owner_sessions.as_mut(), f.logind) {
        (Some(list), Ok(more)) => list.extend(more),
        _ => s.owner_sessions = None,
    }
    s
}

// ---- Custody of the spool and the state ----

/// Who must own the spool, its requests and the state. Production is root ([`Custody::ROOT`]);
/// only the tests can name another owner.
#[derive(Clone, Copy, Debug)]
pub struct Custody {
    uid: u32,
    gid: u32,
    ancestors: bool,
}

impl Custody {
    /// `root:root`, with every ancestor directory checked.
    pub const ROOT: Custody = Custody { uid: 0, gid: 0, ancestors: true };

    #[cfg(test)]
    pub(crate) fn for_test(uid: u32, gid: u32) -> Custody {
        Custody { uid, gid, ancestors: false }
    }

    /// The directory must be a real directory (not a symlink), owned by the custodian, with mode
    /// exactly `0700` (no group or world bit, no set-id or sticky bit, every owner bit); every
    /// ancestor must be a root-owned directory that is not group- or world-writable.
    pub fn check_dir(&self, dir: &Path, code: &'static str) -> Result<(), Rejected> {
        if !dir.is_absolute()
            || dir.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir))
        {
            return Err(Rejected::new(code));
        }
        if self.ancestors {
            let mut at = PathBuf::new();
            for c in dir.parent().ok_or(Rejected::new(code))?.components() {
                at.push(c);
                let m = std::fs::symlink_metadata(&at).map_err(|_| Rejected::new(code))?;
                if !m.is_dir() || m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o022 != 0 {
                    return Err(Rejected::new(code));
                }
            }
        }
        let m = std::fs::symlink_metadata(dir).map_err(|_| Rejected::new(code))?;
        if m.file_type().is_symlink()
            || !m.is_dir()
            || m.uid() != self.uid
            || m.gid() != self.gid
            || m.mode() & 0o7777 != 0o700
        {
            return Err(Rejected::new(code));
        }
        Ok(())
    }
}

/// Whether a spool entry name is a request: `[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}` ending `.req`.
pub fn request_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".req") else { return false };
    !stem.is_empty()
        && stem.len() <= 64
        && !stem.starts_with('.')
        && stem.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The request files waiting, in name order, at most [`MAX_REQUESTS_PER_RUN`]. Hidden files
/// (a writer's `.name.tmp`) and other names are not requests and are left alone.
pub fn list_requests(spool: &Path, custody: &Custody) -> Result<Vec<PathBuf>, Rejected> {
    custody.check_dir(spool, "spool_custody")?;
    let mut names = Vec::new();
    for (i, e) in std::fs::read_dir(spool).map_err(|_| Rejected::new("spool_custody"))?.enumerate() {
        if i >= MAX_SPOOL_ENTRIES {
            break;
        }
        let e = e.map_err(|_| Rejected::new("spool_custody"))?;
        if let Some(n) = e.file_name().to_str()
            && request_name(n)
        {
            names.push(n.to_owned());
        }
    }
    names.sort();
    names.truncate(MAX_REQUESTS_PER_RUN);
    Ok(names.into_iter().map(|n| spool.join(n)).collect())
}

/// Read one request file under the custody rules and remove it. The file is removed whether it
/// is accepted or refused ([`discard_request`]), so a request is never read twice and a bad
/// file cannot jam the spool.
pub fn take_request(path: &Path, custody: &Custody) -> Result<Vec<u8>, Rejected> {
    let result = read_request(path, custody);
    discard_request(path)?;
    result.map(|r| r.raw)
}

fn sync_parent(path: &Path) -> Result<(), Rejected> {
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|_| Rejected::new("request_remove_failed"))?;
    }
    Ok(())
}

/// Take a spool entry out of the `*.req` namespace (so the path unit's glob no longer matches
/// it). A file, link, pipe or other node is unlinked; an empty directory is removed; a non-empty
/// directory is renamed to a hidden `.stray-<inode>-<name>` (never read, never recursed into).
pub fn discard_request(path: &Path) -> Result<(), Rejected> {
    let gone = || Rejected::new("request_remove_failed");
    let m = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(gone()),
    };
    if m.is_dir() {
        if std::fs::remove_dir(path).is_err() {
            let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(gone)?;
            let hidden = path.with_file_name(format!(".stray-{}-{name}", m.ino()));
            if hidden.symlink_metadata().is_ok() {
                return Err(gone());
            }
            std::fs::rename(path, &hidden).map_err(|_| gone())?;
        }
    } else {
        std::fs::remove_file(path).map_err(|_| gone())?;
    }
    sync_parent(path)
}

/// Remove a kept request file only if it is still the one that was read (same device and
/// inode); a file renamed over it since is a new request and is left for the next run.
fn remove_if_same(path: &Path, dev: u64, ino: u64) -> Result<(), Rejected> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Rejected::new("request_remove_failed")),
        Ok(m) if m.dev() != dev || m.ino() != ino => Ok(()),
        Ok(_) => {
            std::fs::remove_file(path).map_err(|_| Rejected::new("request_remove_failed"))?;
            sync_parent(path)
        }
    }
}

/// A request file as read: its bytes and which file it was.
struct ReadRequest {
    raw: Vec<u8>,
    dev: u64,
    ino: u64,
}

fn read_request(path: &Path, custody: &Custody) -> Result<ReadRequest, Rejected> {
    let lm = std::fs::symlink_metadata(path).map_err(|_| Rejected::new("request_unreadable"))?;
    if lm.file_type().is_symlink() {
        return Err(Rejected::new("request_symlink"));
    }
    // Never open a device, pipe, socket or directory.
    if !lm.is_file() {
        return Err(Rejected::new("request_not_regular"));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        .open(path)
        .map_err(|_| Rejected::new("request_unreadable"))?;
    let m = file.metadata().map_err(|_| Rejected::new("request_unreadable"))?;
    if !m.is_file() {
        return Err(Rejected::new("request_not_regular"));
    }
    if m.uid() != custody.uid || m.gid() != custody.gid {
        return Err(Rejected::new("request_owner"));
    }
    if m.mode() & 0o7777 != 0o600 {
        return Err(Rejected::new("request_mode"));
    }
    if m.nlink() != 1 {
        return Err(Rejected::new("request_links"));
    }
    if m.ino() != lm.ino() || m.dev() != lm.dev() {
        return Err(Rejected::new("request_replaced"));
    }
    if m.len() > MAX_REQUEST_BYTES as u64 {
        return Err(Rejected::new("request_too_large"));
    }
    let mut raw = Vec::new();
    file.take(MAX_REQUEST_BYTES as u64 + 1).read_to_end(&mut raw).map_err(|_| Rejected::new("request_unreadable"))?;
    if raw.len() > MAX_REQUEST_BYTES {
        return Err(Rejected::new("request_too_large"));
    }
    Ok(ReadRequest { raw, dev: m.dev(), ino: m.ino() })
}

// ---- The request line ----

/// A request, as read from the spool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// A signed standing authorisation for a block.
    Block {
        /// The canonical standing authorisation bytes.
        manifest: Vec<u8>,
        /// Its signature.
        envelope: SignatureEnvelope,
    },
    /// Remove one address early. Unsigned.
    Unblock {
        /// The address.
        address: Ipv4Addr,
    },
}

/// Parse one request file: exactly one line, printable ASCII, ending in one newline.
/// - `spudguard.block-request.v1 block <key_id> <base64 signature> <base64 canonical manifest>`
/// - `spudguard.block-request.v1 unblock <dotted-quad>`
pub fn parse_request(raw: &[u8]) -> Result<Request, Rejected> {
    let refuse = || Rejected::new("request_invalid");
    if raw.len() > MAX_REQUEST_BYTES {
        return Err(Rejected::new("request_too_large"));
    }
    let line = raw.strip_suffix(b"\n").ok_or_else(refuse)?;
    if line.is_empty() || !line.iter().all(|b| (0x20..0x7f).contains(b)) {
        return Err(refuse());
    }
    let text = std::str::from_utf8(line).map_err(|_| refuse())?;
    let parts: Vec<&str> = text.split(' ').collect();
    match parts.as_slice() {
        [schema, "block", key_id, sig, manifest] if *schema == REQUEST_SCHEMA => {
            let manifest =
                base64::engine::general_purpose::STANDARD.decode(manifest.as_bytes()).map_err(|_| refuse())?;
            if manifest.len() > standing::MAX_STANDING_BYTES {
                return Err(Rejected::new("standing_too_large"));
            }
            let envelope = SignatureEnvelope {
                alg: SignatureAlg::AutoEd25519,
                key_id: (*key_id).to_owned(),
                signature: (*sig).to_owned(),
                authenticator_data: None,
                client_data_json: None,
            };
            Ok(Request::Block { manifest, envelope })
        }
        [schema, "unblock", addr] if *schema == REQUEST_SCHEMA => {
            Ok(Request::Unblock { address: address::parse_strict(addr).ok_or_else(refuse)? })
        }
        _ => Err(refuse()),
    }
}

/// The line for a signed block request (the writer's side; used by the bridge and the tests).
pub fn block_line(manifest: &[u8], envelope: &SignatureEnvelope) -> String {
    format!(
        "{REQUEST_SCHEMA} block {} {} {}\n",
        envelope.key_id,
        envelope.signature,
        base64::engine::general_purpose::STANDARD.encode(manifest)
    )
}

/// The line for an early unblock.
pub fn unblock_line(addr: Ipv4Addr) -> String {
    format!("{REQUEST_SCHEMA} unblock {addr}\n")
}

// ---- Daily caps ----

/// One block per machine per UTC day and a local ceiling of [`LAB_PER_DAY`], as slot files in a
/// root-only directory, each created exclusively and synced before the block is applied. A
/// slot once taken is never given back, even if the block then fails. The days come from a clock
/// that can be wrong, so the newest charged day is never pruned and no earlier day can be
/// charged after it: a clock that steps on and back (or a restart in between) frees no slot.
pub struct DayCaps {
    dir: PathBuf,
}

impl DayCaps {
    /// The directory must pass [`Custody::check_dir`].
    pub fn open(dir: &Path, custody: &Custody) -> Result<Self, Rejected> {
        custody.check_dir(dir, "day_caps_directory")?;
        Ok(DayCaps { dir: dir.into() })
    }

    fn create(&self, name: &str, digest: &Sha256Hex) -> Result<bool, Rejected> {
        use std::io::Write;
        let path = self.dir.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW | O_CLOEXEC)
            .open(&path)
        {
            Ok(mut f) => {
                f.write_all(digest.as_str().as_bytes()).map_err(|_| Rejected::new("day_cap_write_failed"))?;
                f.sync_all().map_err(|_| Rejected::new("day_cap_write_failed"))?;
                std::fs::File::open(&self.dir)
                    .and_then(|d| d.sync_all())
                    .map_err(|_| Rejected::new("day_cap_write_failed"))?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(_) => Err(Rejected::new("day_cap_write_failed")),
        }
    }

    /// Charge one block to UTC day `day`. Refused with `block_daily_limit` when this machine's
    /// slot is taken, or `block_lab_daily_limit` when every local ceiling slot is. Refused with
    /// `block_clock_behind_day_caps` when a later day has been charged already: the clock is
    /// wrong now or was wrong then, and either way an earlier day's slots cannot be trusted to
    /// limit anything.
    pub fn take(&self, day: i64, digest: &Sha256Hex) -> Result<(), Rejected> {
        if hostblock::slot_days(&self.dir, "", "day_caps_directory")?.iter().any(|(d, _)| *d > day) {
            return Err(Rejected::new("block_clock_behind_day_caps"));
        }
        let mut host = false;
        for n in 1..=HOST_PER_DAY {
            if self.create(&format!("{day}.host{n}"), digest)? {
                host = true;
                break;
            }
        }
        if !host {
            return Err(Rejected::new("block_daily_limit"));
        }
        for n in 1..=LAB_PER_DAY {
            if self.create(&format!("{day}.lab{n}"), digest)? {
                return Ok(());
            }
        }
        Err(Rejected::new("block_lab_daily_limit"))
    }

    /// Slots taken on `day` (host, lab).
    pub fn count(&self, day: i64) -> (u32, u32) {
        let n = |kind: &str, max: u32| {
            (1..=max).filter(|i| self.dir.join(format!("{day}.{kind}{i}")).symlink_metadata().is_ok()).count() as u32
        };
        (n("host", HOST_PER_DAY), n("lab", LAB_PER_DAY))
    }

    /// Remove slot files older than two days, but never those of the newest charged day,
    /// whatever `today` says ([`hostblock::prune_slots`]).
    pub fn prune(&self, today: i64) -> Result<u32, Rejected> {
        hostblock::prune_slots(&self.dir, "", today, "day_caps_directory")
    }
}

// ---- Applying ----

/// The durable state and the clock, needed only by blocks.
pub struct BlockState<'a> {
    /// When the run read its facts (UTC seconds).
    pub started: i64,
    /// The clock (UTC seconds), read again for every block.
    pub clock: Box<dyn Fn() -> Result<i64, Rejected> + 'a>,
    /// Single-use ids (durable).
    pub nonces: &'a mut dyn NonceLedger,
    /// Daily caps.
    pub caps: &'a DayCaps,
}

impl BlockState<'_> {
    /// Now. Refused with `block_clock_went_back` when the clock is behind the start of this run,
    /// or `block_run_too_long` when it is more than [`MAX_RUN_SECONDS`] past it (a slow run, or
    /// a clock that stepped on): the facts the run decided on are then not current.
    pub fn read_now(&self) -> Result<i64, Rejected> {
        let now = (self.clock)()?;
        match now.checked_sub(self.started) {
            Some(0..=MAX_RUN_SECONDS) => Ok(now),
            Some(..0) => Err(Rejected::new("block_clock_went_back")),
            _ => Err(Rejected::new("block_run_too_long")),
        }
    }
}

/// What the applier needs to admit and apply one block. Unblocks need none of it.
pub struct Context<'a> {
    /// This machine's identity (from [`MACHINE_PATH`], never from a request).
    pub machine: &'a str,
    /// The automation switch.
    pub switch: Switch,
    /// Pinned automation keys.
    pub keys: &'a StandingKeyring,
    /// The clock is synchronised.
    pub time_trusted: bool,
    /// This machine's never-list ([`never_list`]).
    pub never: &'a SiteAddresses,
    /// The state blocks need, or why it could not be opened (the state directory, the
    /// single-use journal, the day caps, their pruning, or the clock). An `Err` refuses every
    /// block with its code and never stops an unblock.
    pub state: Result<BlockState<'a>, Rejected>,
}

/// The receipt of an applied block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockReceipt {
    /// The address.
    pub address: Ipv4Addr,
    /// The kernel timeout.
    pub seconds: u32,
    /// When it ends by itself.
    pub ends_at: i64,
    /// The standing authorisation's digest.
    pub authorisation: Sha256Hex,
    /// The element as read back.
    pub read_back: Element,
}

/// A refused block, with the address when the signature was good enough to read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRefused {
    /// Stable code.
    pub code: &'static str,
    /// The address asked for (only after the signature verified).
    pub address: Option<Ipv4Addr>,
}

/// Admit a signed block request and apply it. Every refusal happens before the firewall
/// changes. A failure after the add was sent (nft's own error, or a read-back that is not
/// exactly this element) removes the element again ([`withdraw`]).
pub fn admit_and_block(
    manifest: &[u8],
    envelope: &SignatureEnvelope,
    ctx: &mut Context<'_>,
    backend: &mut dyn CommandBackend,
) -> Result<BlockReceipt, BlockRefused> {
    admit_and_block_guarded(manifest, envelope, ctx, backend, None)
}

/// As [`admit_and_block`], with the circuit breaker, where the owner switched it on. The block
/// reserves its place before anything in the firewall changes, and how it went is recorded.
pub fn admit_and_block_guarded(
    manifest: &[u8],
    envelope: &SignatureEnvelope,
    ctx: &mut Context<'_>,
    backend: &mut dyn CommandBackend,
    mut gate: Option<&mut BreakerGate>,
) -> Result<BlockReceipt, BlockRefused> {
    let refused = |code: &'static str, address: Option<Ipv4Addr>| BlockRefused { code, address };
    let st = ctx.state.as_mut().map_err(|e| refused(e.code(), None))?;
    let now = st.read_now().map_err(|e| refused(e.code(), None))?;
    let mut sctx = standing::Context {
        switch: ctx.switch,
        keys: ctx.keys,
        role: ExecutorRole::HostFirewall { machine: ctx.machine },
        now,
        time_trusted: ctx.time_trusted,
        nonces: &mut *st.nonces,
        max_block_seconds: SET_TIMEOUT_SECONDS,
    };
    let admitted = match standing::admit(manifest, envelope, &mut sctx) {
        Ok(a) => a,
        Err(e) if e.code() == "standing_address_refused" => {
            // The signature verified (the address is checked last), so the address can be named
            // with its exact reason.
            let addr = StandingManifest::parse(manifest).ok().and_then(|m| match m.action {
                standing::StandingAction::BlockAddress { address, .. } => address::parse_strict(&address),
                standing::StandingAction::GuestLease { .. } => None,
            });
            let code = addr.and_then(compiled_refusal).unwrap_or("standing_address_refused");
            return Err(refused(code, addr));
        }
        Err(e) => return Err(refused(e.code(), None)),
    };
    let AdmittedAction::Block { address: addr, seconds } = *admitted.action() else {
        return Err(refused("standing_wrong_executor", None));
    };
    refuse_address(addr, ctx.never).map_err(|e| refused(e.code(), Some(addr)))?;
    let found = find_table(backend).map_err(|e| refused(e.code(), Some(addr)))?;
    let active = |t: &TableState| !t.elements.is_empty();
    if found.as_ref().is_some_and(active) {
        return Err(refused("block_already_active", Some(addr)));
    }
    let at = Reading { now, trusted: ctx.time_trusted };
    let target = addr.to_string();
    let denied = |e: Rejected| refused(e.code(), Some(addr));
    if let Some(gate) = gate.as_deref_mut() {
        // A block the breaker would refuse does not use up the day's one.
        gate.check(ContainmentClass::AddressBlock, &target, at).map_err(denied)?;
    }
    st.caps.take(now.div_euclid(86_400), admitted.digest()).map_err(denied)?;
    let reservation = match gate.as_deref_mut() {
        Some(gate) => Some(gate.reserve(ContainmentClass::AddressBlock, &target, at).map_err(denied)?),
        None => None,
    };
    let put = put_block(backend, addr, seconds, found.is_none());
    if let (Some(gate), Some(reservation)) = (gate, reservation) {
        gate.settle(reservation, block_outcome(&put), at);
    }
    put.map(|read_back| BlockReceipt {
        address: addr,
        seconds,
        ends_at: now.saturating_add(i64::from(seconds)),
        authorisation: admitted.digest().clone(),
        read_back,
    })
    .map_err(|code| refused(code, Some(addr)))
}

/// What the breaker is told of a block: the element read back, or the code of a refusal.
pub(crate) fn block_outcome<T>(put: &Result<T, &'static str>) -> ContainmentOutcome {
    match put {
        Ok(_) => ContainmentOutcome::Applied,
        Err(code) if *code == MAY_BE_IN_FORCE => ContainmentOutcome::RollbackUnconfirmed,
        Err(code) if *code == "block_readback_failed" => ContainmentOutcome::ReadbackFailed,
        Err(_) => ContainmentOutcome::ApplyFailed,
    }
}

/// Change the firewall: make the table if it is missing, add the element, read it back.
fn put_block(
    backend: &mut dyn CommandBackend,
    addr: Ipv4Addr,
    seconds: u32,
    missing: bool,
) -> Result<Element, &'static str> {
    if missing && !create_table(backend).map_err(|e| e.code())?.elements.is_empty() {
        return Err("block_already_active");
    }
    if let Err(e) = run(backend, &ARGV_APPLY, add_script(addr, seconds).into_bytes()) {
        // nft can fail (time out, say) after the kernel took the element.
        return Err(withdraw(backend, addr, e.code()));
    }
    let back = read_table(backend);
    let found = back.as_ref().ok().and_then(|t| {
        t.elements
            .iter()
            .copied()
            .find(|e| e.address == addr && e.timeout == u64::from(seconds) && (1..=u64::from(seconds)).contains(&e.expires))
    });
    match (found, back.as_ref().map(|t| t.elements.len())) {
        (Some(read_back), Ok(1)) => Ok(read_back),
        _ => Err(withdraw(backend, addr, "block_readback_failed")),
    }
}

/// Take out an element whose add is not certain. `code` when it is shown not to be there,
/// [`MAY_BE_IN_FORCE`] when that cannot be shown.
fn withdraw(backend: &mut dyn CommandBackend, addr: Ipv4Addr, code: &'static str) -> &'static str {
    match unblock(backend, addr) {
        Ok(Unblocked::Removed | Unblocked::AlreadyGone) => code,
        Err(_) => MAY_BE_IN_FORCE,
    }
}

/// What [`unblock`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unblocked {
    /// The element was removed.
    Removed,
    /// It was not there (already expired, never added, or no table).
    AlreadyGone,
}

/// Remove one address from `v4`. Unsigned and uncapped; it can only shorten a block. A table of
/// another shape is refused and left alone.
pub fn unblock(backend: &mut dyn CommandBackend, addr: Ipv4Addr) -> Result<Unblocked, Rejected> {
    if !hostblock::parse_table_present(&run(backend, &ARGV_TABLES, Vec::new())?)? {
        return Ok(Unblocked::AlreadyGone);
    }
    if !read_table(backend)?.elements.iter().any(|e| e.address == addr) {
        return Ok(Unblocked::AlreadyGone);
    }
    run(backend, &ARGV_APPLY, delete_script(addr).into_bytes())?;
    if read_table(backend)?.elements.iter().any(|e| e.address == addr) {
        return Err(Rejected::new("unblock_not_verified"));
    }
    Ok(Unblocked::Removed)
}

/// One handled request, for the journal. Holds codes, typed addresses and digests only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// `block`, `unblock` or `unknown` (unreadable file).
    pub kind: &'static str,
    /// `applied`, `removed`, `already_gone` or a refusal code.
    pub result: &'static str,
    /// The address, when known.
    pub address: Option<Ipv4Addr>,
    /// Block seconds, when applied.
    pub seconds: Option<u32>,
    /// When an applied block ends by itself.
    pub ends_at: Option<i64>,
    /// The authorisation digest, when applied.
    pub authorisation: Option<Sha256Hex>,
    /// The request file was kept in the spool for the next run (an unblock that did not finish).
    pub kept: bool,
}

impl Outcome {
    fn new(kind: &'static str, result: &'static str, address: Option<Ipv4Addr>) -> Self {
        Outcome { kind, result, address, seconds: None, ends_at: None, authorisation: None, kept: false }
    }

    /// One journal line: `spud-block-apply kind=… result=… [address=…] [seconds=…] [ends_at=…]
    /// [auth=…] [kept=retry]`.
    pub fn line(&self) -> String {
        let mut s = format!("spud-block-apply kind={} result={}", self.kind, self.result);
        if let Some(a) = self.address {
            s.push_str(&format!(" address={a}"));
        }
        if let Some(n) = self.seconds {
            s.push_str(&format!(" seconds={n}"));
        }
        if let Some(t) = self.ends_at {
            s.push_str(&format!(" ends_at={t}"));
        }
        if let Some(d) = &self.authorisation {
            s.push_str(&format!(" auth={}", d.as_str()));
        }
        if self.kept {
            s.push_str(" kept=retry");
        }
        s
    }
}

/// Whether an unblock result is final, so its request file may go: done, nothing to do, or a
/// table of a shape this applier must never touch (retrying cannot change that).
fn unblock_final(r: &Result<Unblocked, Rejected>) -> bool {
    match r {
        Ok(Unblocked::Removed | Unblocked::AlreadyGone) => true,
        Err(e) => e.code() == "block_table_unexpected",
    }
}

fn record(out: &mut Vec<Outcome>, emit: &mut dyn FnMut(&Outcome), o: Outcome) {
    emit(&o);
    out.push(o);
}

/// Handle every waiting request once. Every file is read first. Block requests and refused
/// files are removed before anything is acted on (a block is never applied twice). Then unblocks
/// run before blocks (shortening never waits behind a new block); an unblock's file is removed
/// only after it finished ([`unblock_final`]), so a crash or a passing nft failure leaves it for
/// the next run (`kept=retry`). Each outcome goes to `emit` the moment it is known.
pub fn run_spool(
    spool: &Path,
    custody: &Custody,
    ctx: &mut Context<'_>,
    backend: &mut dyn CommandBackend,
    emit: &mut dyn FnMut(&Outcome),
) -> Result<Vec<Outcome>, Rejected> {
    run_spool_guarded(spool, custody, ctx, backend, emit, None)
}

/// As [`run_spool`], with the circuit breaker, where the owner switched it on. It can refuse a
/// block and never an unblock, which is done first and only then noted.
pub fn run_spool_guarded(
    spool: &Path,
    custody: &Custody,
    ctx: &mut Context<'_>,
    backend: &mut dyn CommandBackend,
    emit: &mut dyn FnMut(&Outcome),
    mut gate: Option<&mut BreakerGate>,
) -> Result<Vec<Outcome>, Rejected> {
    let mut out = Vec::new();
    let mut blocks = Vec::new();
    let mut unblocks = Vec::new();
    for path in list_requests(spool, custody)? {
        let read = read_request(&path, custody);
        match read.and_then(|r| parse_request(&r.raw).map(|q| (q, r.dev, r.ino))) {
            Ok((Request::Unblock { address }, dev, ino)) => unblocks.push((path, address, dev, ino)),
            Ok((Request::Block { manifest, envelope }, _, _)) => match discard_request(&path) {
                Ok(()) => blocks.push((manifest, envelope)),
                Err(e) => {
                    let mut o = Outcome::new("block", e.code(), None);
                    o.kept = true;
                    record(&mut out, emit, o);
                }
            },
            Err(e) => {
                let (code, kept) = match discard_request(&path) {
                    Ok(()) => (e.code(), false),
                    Err(d) => (d.code(), true),
                };
                let mut o = Outcome::new("unknown", code, None);
                o.kept = kept;
                record(&mut out, emit, o);
            }
        }
    }
    for (path, addr, dev, ino) in unblocks {
        let r = unblock(backend, addr);
        if let Some(gate) = gate.as_deref_mut() {
            let at = Reading::wall(ctx.time_trusted);
            gate.removal(ContainmentClass::AddressBlock, &addr.to_string(), r.is_ok(), at);
        }
        let result = match &r {
            Ok(Unblocked::Removed) => "removed",
            Ok(Unblocked::AlreadyGone) => "already_gone",
            Err(e) => e.code(),
        };
        let mut o = Outcome::new("unblock", result, Some(addr));
        o.kept = !(unblock_final(&r) && remove_if_same(&path, dev, ino).is_ok());
        record(&mut out, emit, o);
    }
    for (manifest, envelope) in blocks {
        let o = match admit_and_block_guarded(&manifest, &envelope, ctx, backend, gate.as_deref_mut()) {
            Ok(r) => Outcome {
                kind: "block",
                result: "applied",
                address: Some(r.address),
                seconds: Some(r.seconds),
                ends_at: Some(r.ends_at),
                authorisation: Some(r.authorisation),
                kept: false,
            },
            Err(r) => Outcome::new("block", r.code, r.address),
        };
        record(&mut out, emit, o);
    }
    Ok(out)
}

/// Read this machine's identity file (one token, root-owned).
pub fn read_machine() -> Result<String, Rejected> {
    let raw = spud_response::denylist::read_root_file(Path::new(MACHINE_PATH), 256)
        .map_err(|_| Rejected::new("machine_identity_unreadable"))?;
    let text = std::str::from_utf8(&raw).map_err(|_| Rejected::new("machine_identity_unreadable"))?;
    let id = text.strip_suffix('\n').unwrap_or(text);
    spud_proto::types::text::token(id, 128).map_err(|_| Rejected::new("machine_identity_unreadable"))?;
    Ok(id.to_owned())
}

/// Read the pinned automation keys (root-owned file, [`standing::KEYS_PATH`]). No owner key is
/// pinned on an ordinary machine, so there is nothing for the cross-role check to compare.
pub fn read_keys() -> Result<StandingKeyring, Rejected> {
    let raw = spud_response::denylist::read_root_file(Path::new(standing::KEYS_PATH), 4096)
        .map_err(|_| Rejected::new("standing_keys_unreadable"))?;
    let text = std::str::from_utf8(&raw).map_err(|_| Rejected::new("standing_keys_invalid"))?;
    StandingKeyring::parse(text, &[])
}

/// Whether the owner switched the circuit breaker on ([`BREAKER_PATH`], a root-owned file with
/// `on` or `off`). No file is off. A file that cannot be read, or says anything else, refuses
/// every block: the owner meant something by it.
pub fn read_breaker() -> Option<BreakerGate> {
    let path = Path::new(BREAKER_PATH);
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        _ => {}
    }
    let raw = spud_response::denylist::read_root_file(path, 16);
    parse_breaker(raw.as_deref().ok(), &Path::new(STATE_DIR).join(crate::breaker_gate::STATE_DIR))
}

fn parse_breaker(raw: Option<&[u8]>, dir: &Path) -> Option<BreakerGate> {
    match raw {
        Some(b"on" | b"on\n") => Some(BreakerGate::open(dir, crate::circuit_breaker::BreakerLimits::default())),
        Some(b"off" | b"off\n") => None,
        _ => Some(BreakerGate::unusable("breaker_config_invalid")),
    }
}

/// The owner's breaker commands ([`crate::breaker_gate::console`]) for this applier: root at a
/// terminal. `init` also makes the directory, in the state directory, which must be sound.
pub fn console_breaker(verb: &str) -> Result<String, Rejected> {
    crate::local::operator_session()?;
    let state = Path::new(STATE_DIR);
    Custody::ROOT.check_dir(state, "state_custody")?;
    if verb == "init" {
        crate::state_custody::ensure_dir(state, crate::breaker_gate::STATE_DIR, "breaker_dir_custody")?;
    }
    crate::breaker_gate::console(&state.join(crate::breaker_gate::STATE_DIR), verb)
}

/// Who may own the time-sync marker's parts: `root` (0 in production) owns `/run` and
/// `/run/systemd`; the marker directory and the marker may be owned by `root` or by the
/// resolved [`TIMESYNC_USER`] (`None` when it could not be resolved: then only `root`).
#[derive(Clone, Copy, Debug)]
pub struct MarkerOwners {
    /// The root account (0 in production; the tests name their own user).
    pub root: u32,
    /// systemd-timesyncd's account, resolved from `/etc/passwd` and `/etc/group` only.
    pub timesync: Option<u32>,
}

/// systemd-timesyncd's marker, checked in place: `run_dir` and `run_dir/systemd` are real
/// directories owned by `owners.root`, not group- or world-writable; then
/// [`timesync_marker_trusted`] on `run_dir/systemd/timesync`.
pub fn time_marker_trusted(run_dir: &Path, owners: MarkerOwners, now: i64) -> Result<(), Rejected> {
    let systemd = run_dir.join("systemd");
    for dir in [run_dir, systemd.as_path()] {
        let m = std::fs::symlink_metadata(dir).map_err(|_| Rejected::new("time_untrusted"))?;
        if m.file_type().is_symlink() || !m.is_dir() || m.uid() != owners.root || m.mode() & 0o022 != 0 {
            return Err(Rejected::new("time_untrusted"));
        }
    }
    timesync_marker_trusted(&systemd.join("timesync"), owners, now)
}

/// The marker directory is a real directory owned by `owners.root` or `owners.timesync`, not
/// group- or world-writable; `synchronized` in it is a regular file (not a symlink), one link,
/// owned by either of them, not group- or world-writable, and touched within the last
/// [`TIME_SYNC_MAX_AGE_SECONDS`] of `now` (and not more than five minutes ahead of it).
pub fn timesync_marker_trusted(timesync_dir: &Path, owners: MarkerOwners, now: i64) -> Result<(), Rejected> {
    let untrusted = || Rejected::new("time_untrusted");
    let either = |uid: u32| uid == owners.root || owners.timesync == Some(uid);
    let d = std::fs::symlink_metadata(timesync_dir).map_err(|_| untrusted())?;
    if d.file_type().is_symlink() || !d.is_dir() || !either(d.uid()) || d.mode() & 0o022 != 0 {
        return Err(untrusted());
    }
    let m = std::fs::symlink_metadata(timesync_dir.join("synchronized")).map_err(|_| untrusted())?;
    if !m.file_type().is_file() || m.nlink() != 1 || !either(m.uid()) || m.mode() & 0o022 != 0 {
        return Err(untrusted());
    }
    let age = now.checked_sub(m.mtime()).ok_or_else(untrusted)?;
    if !(-TIME_SYNC_FUTURE_SLACK_SECONDS..=TIME_SYNC_MAX_AGE_SECONDS).contains(&age) {
        return Err(untrusted());
    }
    Ok(())
}

/// The clock is trusted when systemd-timesyncd's marker passes [`time_marker_trusted`] at `now`.
/// The timesync account comes from the local account files only (no name service).
pub fn read_time_trusted(now: i64) -> bool {
    let timesync = crate::service_identity::resolve_name(TIMESYNC_USER).ok().map(|(uid, _)| uid);
    time_marker_trusted(Path::new(RUN_DIR), MarkerOwners { root: 0, timesync }, now).is_ok()
}

/// Read at most `max` bytes of a regular file (opened without blocking, so a pipe put in its
/// place cannot hang the run); a longer file is refused with `code`, never truncated.
pub fn read_bounded(path: &Path, max: usize, code: &'static str) -> Result<Vec<u8>, Rejected> {
    let refuse = || Rejected::new(code);
    let file =
        std::fs::OpenOptions::new().read(true).custom_flags(O_NONBLOCK | O_CLOEXEC).open(path).map_err(|_| refuse())?;
    if !file.metadata().map_err(|_| refuse())?.is_file() {
        return Err(refuse());
    }
    let mut raw = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut raw).map_err(|_| refuse())?;
    if raw.len() > max { Err(refuse()) } else { Ok(raw) }
}

/// Read this machine's never-list from its fixed paths, every read bounded.
pub fn read_never_list() -> SiteAddresses {
    let never = spud_response::denylist::read_root_file(Path::new(hostblock::NEVER_PATH), hostblock::MAX_NEVER_BYTES);
    let never_text = never
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|b| std::str::from_utf8(b).map_err(|_| Rejected::new("never_file_invalid")));
    let resolv = read_bounded(Path::new("/etc/resolv.conf"), MAX_RESOLV_BYTES, "resolver_unreadable");
    let resolv_text = resolv
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|b| std::str::from_utf8(b).map_err(|_| Rejected::new("resolver_unreadable")));
    let route = read_bounded(Path::new("/proc/net/route"), MAX_ROUTE_BYTES, "route_table_unreadable")
        .and_then(|b| String::from_utf8(b).map_err(|_| Rejected::new("route_table_unreadable")));
    let utmp = read_bounded(Path::new("/run/utmp"), MAX_UTMP_BYTES, "login_records_unreadable");
    never_list(LocalFacts {
        never_file: never_text,
        resolv_conf: resolv_text,
        proc_route: route.as_deref().map_err(Clone::clone),
        utmp: utmp.as_deref().map_err(Clone::clone),
        logind: read_logind_sessions(Path::new(LOGIND_SESSIONS_DIR), 0),
    })
}

#[cfg(test)]
#[path = "blockapply_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "stage_a3_drills_tests.rs"]
mod stage_a3_drills;
