//! The first automatic adapter: one outside address blocked at this machine's own firewall
//! for at most fifteen minutes (`spud_response::auto::ActionClass::BlockAddress`).
//!
//! **What it touches.** Only its own table, `inet spudguard_block`, which it creates if absent
//! and never changes once created: one set `block4` (IPv4 addresses, per-element timeouts,
//! room for **one** element, so the kernel itself refuses a second block) and one input chain
//! with one rule that drops traffic from addresses in the set. It never lists, changes or
//! deletes any other table, chain, set or rule. A table of that name with any other shape is
//! refused and left alone. Every command it can run is fixed here; the address is the only
//! variable and is a typed, already-checked IPv4 address.
//!
//! **How the block ends.** Each element carries its own kernel timeout. The kernel removes it
//! when the timeout passes, even if every SpudGuard program is dead (shown by the namespace
//! test). Removing it early ([`unblock`]) is always allowed and needs no signature, like
//! release.
//!
//! **What it refuses**, before running anything: everything [`spud_response::auto::standing`]
//! refuses (switch off, bad signature, replay, outside the 90-second window, another class or
//! machine, longer than fifteen minutes, a compiled-forbidden address), then any address on
//! this machine's own never-list ([`local_never_list`]: the site's never-file merged with the
//! gateways from the routing table, the name servers from the resolver file and the addresses
//! of current login sessions), a block while one is already in force, and a second block on
//! the same day ([`DaySlots`], charged before the effect and never refunded).
//!
//! **Which machines can use it today.** Only a machine that runs a program allowed to change
//! its own firewall (`CAP_NET_ADMIN`): today that is the hypervisor nodes, where the executor
//! (`sg-apply`) already holds that right; but they are protected machines, and nothing
//! automatic may act on them. The endpoint agent has no right to change the firewall, by
//! design, so an ordinary endpoint cannot use this adapter today. For an ordinary endpoint
//! there would have to be a separate small privileged applier on that machine (its own unit,
//! `CAP_NET_ADMIN` only, no network of its own, reading standing authorisations from a local
//! socket or spool), with the pinned automation key, its switch file, never-file, nonce and
//! day-slot directories installed by the owner's install step, and the agent unchanged.

use crate::breaker_gate::{BreakerGate, Reading};
use crate::circuit_breaker::ContainmentClass;
use crate::cmd::{CommandBackend, CommandSpec, Program};
use spud_proto::types::SignatureEnvelope;
use spud_proto::{Rejected, Sha256Hex, Value};
use spud_response::admission::NonceLedger;
use spud_response::auto::address::{self, SiteAddresses};
use spud_response::auto::standing::{self, AdmittedAction, ExecutorRole, StandingKeyring, Switch};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// Table family.
pub const FAMILY: &str = "inet";
/// Table name.
pub const TABLE: &str = "spudguard_block";
/// Set name.
pub const SET: &str = "block4";
/// Chain name.
pub const CHAIN: &str = "input";
/// Chain priority (just before the usual filter priority).
pub const PRIORITY: i64 = -10;
/// Room in the set: one, so the kernel refuses a second block.
pub const SET_SIZE: u64 = 1;
/// Longest block, compiled.
pub const MAX_BLOCK_SECONDS: u32 = 900;
/// Fixed path of the site's never-file.
pub const NEVER_PATH: &str = "/etc/spudguard/hostblock-never";
/// Largest never-file.
pub const MAX_NEVER_BYTES: usize = 64 * 1024;
/// Largest nft output read.
pub const MAX_NFT_OUTPUT: usize = 256 * 1024;
const NFT_TIMEOUT_MS: u32 = 5_000;

const ARGV_APPLY: [&str; 2] = ["-f", "-"];
const ARGV_TABLES: [&str; 3] = ["-j", "list", "tables"];
const ARGV_TABLE: [&str; 5] = ["-j", "list", "table", FAMILY, TABLE];

/// The script that creates the table. `create table` fails if a table of that name exists,
/// so two creators cannot both succeed; the whole script is one kernel transaction.
pub fn create_script() -> String {
    format!(
        "create table {FAMILY} {TABLE}\n\
         add set {FAMILY} {TABLE} {SET} {{ type ipv4_addr; flags timeout; size {SET_SIZE}; }}\n\
         add chain {FAMILY} {TABLE} {CHAIN} {{ type filter hook input priority {PRIORITY}; policy accept; }}\n\
         add rule {FAMILY} {TABLE} {CHAIN} ip saddr @{SET} drop\n"
    )
}

fn add_script(addr: Ipv4Addr, seconds: u32) -> String {
    format!("add element {FAMILY} {TABLE} {SET} {{ {addr} timeout {seconds}s }}\n")
}

fn delete_script(addr: Ipv4Addr) -> String {
    format!("delete element {FAMILY} {TABLE} {SET} {{ {addr} }}\n")
}

/// Runs only the fixed host-block commands with the real nft (bounded, reaped, no shell, empty
/// environment). Any other command is refused before a process starts.
pub struct HostNftProcess;

/// Exactly one of the compiled scripts: the table creation, or one element added (with a
/// timeout of at most [`MAX_BLOCK_SECONDS`]) or deleted. Nothing else, byte for byte.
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
        return (1..=MAX_BLOCK_SECONDS).contains(&secs) && text == add_script(addr, secs);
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

impl CommandBackend for HostNftProcess {
    fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
        validate_spec(spec)?;
        crate::process::run(Path::new(crate::paths::NFT), spec)
    }
}

fn spec(argv: &[&str], stdin: Vec<u8>) -> CommandSpec {
    CommandSpec {
        program: Program::Nft,
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        stdin,
        timeout_ms: NFT_TIMEOUT_MS,
        max_output: MAX_NFT_OUTPUT,
    }
}

fn run(backend: &mut dyn CommandBackend, argv: &[&str], stdin: Vec<u8>) -> Result<Vec<u8>, Rejected> {
    let s = spec(argv, stdin);
    validate_spec(&s)?;
    backend.execute(&s)
}

// ---- Reading the table back ----

fn bad() -> Rejected {
    Rejected::new("hostblock_table_unexpected")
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

/// Whether our table exists (from `nft -j list tables`, which changes nothing).
pub fn parse_table_present(raw: &[u8]) -> Result<bool, Rejected> {
    let mut found = false;
    for item in parse_output(raw)? {
        if let Some(t) = item.get("table") {
            found |= str_is(t, "family", FAMILY) && str_is(t, "name", TABLE);
        }
    }
    Ok(found)
}

/// One element of our set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Element {
    /// Address.
    pub address: Ipv4Addr,
    /// Its timeout (seconds).
    pub timeout: u64,
    /// Seconds left.
    pub expires: u64,
}

/// Parse `nft -j list table inet spudguard_block`, refusing any shape other than exactly the
/// one [`create_script`] makes. Returns the elements in the set.
pub fn parse_table(raw: &[u8]) -> Result<Vec<Element>, Rejected> {
    let (mut tables, mut chains, mut sets, mut rules) = (0, 0, 0, 0);
    let mut elements = Vec::new();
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
            only_keys(s, &["family", "name", "table", "type", "handle", "size", "count", "flags", "elem"])?;
            let flags = s.get("flags").and_then(Value::as_array).ok_or_else(bad)?;
            if !(str_is(s, "family", FAMILY)
                && str_is(s, "table", TABLE)
                && str_is(s, "name", SET)
                && str_is(s, "type", "ipv4_addr")
                && s.get("size").and_then(Value::as_u64) == Some(SET_SIZE)
                && flags.len() == 1
                && flags.first().and_then(Value::as_str) == Some("timeout"))
            {
                return Err(bad());
            }
            if let Some(list) = s.get("elem") {
                for e in list.as_array().ok_or_else(bad)? {
                    let inner = e.get("elem").ok_or_else(bad)?;
                    only_keys(e, &["elem"])?;
                    only_keys(inner, &["val", "timeout", "expires"])?;
                    let addr = inner
                        .get("val")
                        .and_then(Value::as_str)
                        .and_then(address::parse_strict)
                        .ok_or_else(bad)?;
                    let timeout = inner.get("timeout").and_then(Value::as_u64).ok_or_else(bad)?;
                    let expires = inner.get("expires").and_then(Value::as_u64).unwrap_or(0);
                    elements.push(Element { address: addr, timeout, expires });
                }
            }
            sets += 1;
        } else if let Some(r) = item.get("rule") {
            only_keys(r, &["family", "table", "chain", "handle", "expr"])?;
            let expected = spud_proto::strict::parse(
                br#"[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@block4"}},{"drop":null}]"#,
                &spud_proto::strict::Limits::MANIFEST,
            )
            .map_err(|_| bad())?;
            if !(str_is(r, "family", FAMILY) && str_is(r, "table", TABLE) && str_is(r, "chain", CHAIN))
                || r.get("expr") != Some(&expected)
            {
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
    Ok(elements)
}

/// Create the table if absent, then read it back and check its exact shape. Returns the
/// elements in force.
pub fn ensure_table(backend: &mut dyn CommandBackend) -> Result<Vec<Element>, Rejected> {
    if !parse_table_present(&run(backend, &ARGV_TABLES, Vec::new())?)? {
        run(backend, &ARGV_APPLY, create_script().into_bytes())?;
    }
    read_elements(backend)
}

/// Read the elements in force (the table must exist and have exactly our shape).
pub fn read_elements(backend: &mut dyn CommandBackend) -> Result<Vec<Element>, Rejected> {
    parse_table(&run(backend, &ARGV_TABLE, Vec::new())?)
}

// ---- This machine's own never-list ----

/// Parse the site's never-file. One entry per line, `<list> <address, network or "none">`.
/// Every list must appear at least once (`none` says it is empty on purpose); a missing list,
/// an unknown name or a malformed line refuses the whole file. Lists: `gateway`,
/// `name_server`, `time_source`, `notification_route`, `management`, `approved_machine`,
/// `site_network`, `owner_session`. `management` and `site_network` take networks.
pub fn parse_never_file(text: &str) -> Result<SiteAddresses, Rejected> {
    let mut s = SiteAddresses::default();
    let refuse = || Rejected::new("never_file_invalid");
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split(' ');
        let (Some(name), Some(value), None) = (parts.next(), parts.next(), parts.next()) else { return Err(refuse()) };
        let addr = |v: &str| address::parse_strict(v).ok_or_else(refuse);
        let net = |v: &str| {
            let n: ipnet::Ipv4Net = v.parse().map_err(|_| refuse())?;
            if n.trunc() == n && n.to_string() == v { Ok(n) } else { Err(refuse()) }
        };
        let none = value == "none";
        macro_rules! push {
            ($field:ident, $parse:expr) => {{
                let list = s.$field.get_or_insert_with(Vec::new);
                if !none {
                    list.push($parse(value)?);
                }
            }};
        }
        match name {
            "gateway" => push!(gateways, addr),
            "name_server" => push!(name_servers, addr),
            "time_source" => push!(time_sources, addr),
            "notification_route" => push!(notification_route, addr),
            "management" => push!(management, net),
            "approved_machine" => push!(approved_machines, addr),
            "site_network" => push!(site_networks, net),
            "owner_session" => push!(owner_sessions, addr),
            _ => return Err(refuse()),
        }
    }
    let complete = s.gateways.is_some()
        && s.name_servers.is_some()
        && s.time_sources.is_some()
        && s.notification_route.is_some()
        && s.management.is_some()
        && s.approved_machines.is_some()
        && s.site_networks.is_some()
        && s.owner_sessions.is_some();
    if complete { Ok(s) } else { Err(Rejected::new("never_file_incomplete")) }
}

/// The IPv4 address a text names: dotted quad, or IPv4-mapped IPv6 (a zone suffix ignored).
fn v4_of(text: &str) -> Option<Ipv4Addr> {
    let bare = text.split_once('%').map_or(text, |(a, _)| a);
    bare.parse().ok().or_else(|| bare.parse::<std::net::Ipv6Addr>().ok()?.to_ipv4_mapped())
}

/// Name servers from a resolver file (`nameserver` lines; IPv4, also when written as
/// IPv4-mapped IPv6).
pub fn parse_resolv_conf(text: &str) -> Vec<Ipv4Addr> {
    text.lines()
        .filter_map(|l| {
            let mut p = l.split_whitespace();
            (p.next() == Some("nameserver")).then(|| p.next()).flatten().and_then(v4_of)
        })
        .collect()
}

/// Every gateway in the kernel's IPv4 routing table (`/proc/net/route`). A malformed table is
/// refused: the gateway would not be known.
pub fn parse_proc_route(text: &str) -> Result<Vec<Ipv4Addr>, Rejected> {
    let mut lines = text.lines();
    let header = lines.next().ok_or(Rejected::new("route_table_unreadable"))?;
    if header.split_whitespace().nth(2) != Some("Gateway") {
        return Err(Rejected::new("route_table_unreadable"));
    }
    let mut out = Vec::new();
    for l in lines {
        let hex = l.split_whitespace().nth(2).ok_or(Rejected::new("route_table_unreadable"))?;
        let v = u32::from_str_radix(hex, 16).map_err(|_| Rejected::new("route_table_unreadable"))?;
        // The kernel prints the address in host order of a little-endian machine.
        let a = Ipv4Addr::from(v.swap_bytes());
        if !a.is_unspecified() && !out.contains(&a) {
            out.push(a);
        }
    }
    Ok(out)
}

/// Size of one login record (`struct utmp` on 64-bit Linux with glibc).
pub const UTMP_RECORD: usize = 384;
const UTMP_USER_PROCESS: i16 = 7;

/// Remote IPv4 addresses of current login sessions, from the login-records file (`/run/utmp`).
/// A file whose length is not a whole number of records is refused.
pub fn parse_utmp(raw: &[u8]) -> Result<Vec<Ipv4Addr>, Rejected> {
    if !raw.len().is_multiple_of(UTMP_RECORD) || raw.len() > UTMP_RECORD * 4096 {
        return Err(Rejected::new("login_records_unreadable"));
    }
    let mut out = Vec::new();
    for rec in raw.as_chunks::<UTMP_RECORD>().0 {
        let kind = rec.get(0..2).and_then(|b| b.try_into().ok()).map(i16::from_ne_bytes);
        if kind != Some(UTMP_USER_PROCESS) {
            continue;
        }
        let mut push = |a: Ipv4Addr| {
            if !a.is_unspecified() && !out.contains(&a) {
                out.push(a);
            }
        };
        if let Some(v6) = rec.get(348..364)
            && v6.get(4..16).is_some_and(|rest| rest.iter().all(|b| *b == 0))
            && let Some(v4) = v6.get(0..4).and_then(|b| <[u8; 4]>::try_from(b).ok())
        {
            push(Ipv4Addr::from(v4));
        }
        if let Some(host) = rec.get(76..332) {
            let end = host.iter().position(|b| *b == 0).unwrap_or(host.len());
            if let Some(a) = host.get(..end).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| h.parse().ok()) {
                push(a);
            }
        }
    }
    Ok(out)
}

/// This machine's never-list: the site's never-file merged with what the machine itself knows
/// now. Each part that cannot be read leaves its list "not supplied", which refuses every
/// address.
pub fn local_never_list(
    never_file: Result<&str, Rejected>,
    resolv_conf: Result<&str, Rejected>,
    proc_route: Result<&str, Rejected>,
    utmp: Result<&[u8], Rejected>,
) -> SiteAddresses {
    let mut s = never_file.and_then(parse_never_file).unwrap_or_default();
    match (s.gateways.as_mut(), proc_route.and_then(parse_proc_route)) {
        (Some(list), Ok(more)) => list.extend(more),
        _ => s.gateways = None,
    }
    match (s.name_servers.as_mut(), resolv_conf.map(parse_resolv_conf)) {
        (Some(list), Ok(more)) => list.extend(more),
        _ => s.name_servers = None,
    }
    let sessions = utmp.and_then(|raw| {
        let mut v = parse_utmp(raw)?;
        // A session that came in over IPv6 sockets has its IPv4 address written as `::ffff:…`.
        v.extend(crate::blockapply::parse_utmp_mapped(raw)?);
        Ok(v)
    });
    match (s.owner_sessions.as_mut(), sessions) {
        (Some(list), Ok(more)) => list.extend(more),
        _ => s.owner_sessions = None,
    }
    s
}

/// Read this machine's never-list from its fixed paths: the one [`crate::blockapply`] uses, so
/// that a login session logind knows of and the login records do not is never blocked here.
pub fn read_local_never_list() -> SiteAddresses {
    crate::blockapply::read_never_list()
}

/// Read the switch file at its fixed path (root-owned only). Missing or unreadable is off.
pub fn read_switch() -> Switch {
    spud_response::denylist::read_root_file(Path::new(standing::SWITCH_PATH), 16)
        .map_or(Switch::Off, |raw| standing::parse_switch(&raw))
}

// ---- One block per machine per day ----

/// Most entries looked at in a day-slot directory; more refuses every block.
const MAX_SLOT_ENTRIES: usize = 4096;

/// The day-slot files in `dir` whose names are `<day>.<rest>`, `<rest>` ending in `suffix`.
pub(crate) fn slot_days(dir: &Path, suffix: &str, code: &'static str) -> Result<Vec<(i64, PathBuf)>, Rejected> {
    let mut out = Vec::new();
    for (i, e) in std::fs::read_dir(dir).map_err(|_| Rejected::new(code))?.enumerate() {
        if i >= MAX_SLOT_ENTRIES {
            return Err(Rejected::new(code));
        }
        let e = e.map_err(|_| Rejected::new(code))?;
        let name = e.file_name();
        if let Some((day, rest)) = name.to_str().and_then(|s| s.split_once('.'))
            && rest.ends_with(suffix)
            && let Ok(day) = day.parse::<i64>()
        {
            out.push((day, e.path()));
        }
    }
    Ok(out)
}

/// Remove slot files more than two days older than `today`, but never those of the newest day
/// there is. `today` comes from a clock that can be wrong: one that jumped ahead must not
/// erase the record that today was charged, because it may be set back.
pub(crate) fn prune_slots(dir: &Path, suffix: &str, today: i64, code: &'static str) -> Result<u32, Rejected> {
    let slots = slot_days(dir, suffix, code)?;
    let newest = slots.iter().map(|(d, _)| *d).max();
    let mut removed = 0u32;
    for (day, path) in slots {
        if day < today.saturating_sub(2) && Some(day) != newest {
            std::fs::remove_file(path).map_err(|_| Rejected::new(code))?;
            removed = removed.saturating_add(1);
        }
    }
    Ok(removed)
}

/// One file per day in a private directory, created exclusively and synced before the block
/// is applied. A slot once taken is never given back, even if the block then fails, and no day
/// before the newest taken one can be taken (the clock went back).
pub struct DaySlots {
    dir: PathBuf,
}

impl DaySlots {
    /// The directory must exist, be a real directory and be private to its owner.
    pub fn open(dir: &Path) -> Result<Self, Rejected> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(dir).map_err(|_| Rejected::new("day_slots_directory"))?;
        if !dir.is_absolute() || !m.is_dir() || m.file_type().is_symlink() || m.mode() & 0o077 != 0 {
            return Err(Rejected::new("day_slots_directory"));
        }
        Ok(DaySlots { dir: dir.into() })
    }

    /// Take today's slot (`day` is the UTC day number). Refused if already taken, or if a later
    /// day's is (`block_clock_behind_day_slots`).
    pub fn take(&self, day: i64, digest: &Sha256Hex) -> Result<(), Rejected> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if slot_days(&self.dir, "block", "day_slots_directory")?.iter().any(|(d, _)| *d > day) {
            return Err(Rejected::new("block_clock_behind_day_slots"));
        }
        let path = self.dir.join(format!("{day}.block"));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(&path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    Rejected::new("block_daily_limit")
                } else {
                    Rejected::new("day_slot_write_failed")
                }
            })?;
        f.write_all(digest.as_str().as_bytes()).map_err(|_| Rejected::new("day_slot_write_failed"))?;
        f.sync_all().map_err(|_| Rejected::new("day_slot_write_failed"))?;
        std::fs::File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| Rejected::new("day_slot_write_failed"))
    }

    /// Remove slot files older than two days, but never the newest one ([`prune_slots`]).
    pub fn prune(&self, today: i64) -> Result<u32, Rejected> {
        prune_slots(&self.dir, "block", today, "day_slots_directory")
    }
}

// ---- Admission and the block itself ----

/// What the executor needs to admit and apply one block.
pub struct HostContext<'a> {
    /// This machine's identity (from its own configuration).
    pub machine: &'a str,
    /// The switch ([`read_switch`]).
    pub switch: Switch,
    /// Pinned automation keys.
    pub keys: &'a StandingKeyring,
    /// Now.
    pub now: i64,
    /// The clock is trustworthy.
    pub time_trusted: bool,
    /// Single-use ids (for example [`crate::journal::NonceJournal`]).
    pub nonces: &'a mut dyn NonceLedger,
    /// This machine's never-list ([`read_local_never_list`]).
    pub never: &'a SiteAddresses,
    /// Day slots.
    pub day_slots: &'a DaySlots,
    /// Longest block allowed here (at most [`MAX_BLOCK_SECONDS`]).
    pub max_block_seconds: u32,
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

/// Admit a standing authorisation for a block and apply it. Every refusal happens before the
/// firewall is changed. A failure after the add was sent removes the element again; when that
/// cannot be shown to have worked the code is `block_may_be_in_force` (its kernel timeout still
/// ends it).
pub fn admit_and_block(
    raw: &[u8],
    envelope: &SignatureEnvelope,
    ctx: &mut HostContext<'_>,
    backend: &mut dyn CommandBackend,
) -> Result<BlockReceipt, Rejected> {
    admit_and_block_guarded(raw, envelope, ctx, backend, None)
}

/// As [`admit_and_block`], with the circuit breaker, where the owner switched it on. The block
/// reserves its place before anything in the firewall changes, and how it went is recorded.
pub fn admit_and_block_guarded(
    raw: &[u8],
    envelope: &SignatureEnvelope,
    ctx: &mut HostContext<'_>,
    backend: &mut dyn CommandBackend,
    mut gate: Option<&mut BreakerGate>,
) -> Result<BlockReceipt, Rejected> {
    let mut sctx = standing::Context {
        switch: ctx.switch,
        keys: ctx.keys,
        role: ExecutorRole::HostFirewall { machine: ctx.machine },
        now: ctx.now,
        time_trusted: ctx.time_trusted,
        nonces: &mut *ctx.nonces,
        max_block_seconds: ctx.max_block_seconds.min(MAX_BLOCK_SECONDS),
    };
    let admitted = standing::admit(raw, envelope, &mut sctx)?;
    let AdmittedAction::Block { address: addr, seconds } = *admitted.action() else {
        return Err(Rejected::new("standing_wrong_executor"));
    };
    address::check(addr, ctx.never).map_err(|r| Rejected::new(r.code()))?;
    let present = parse_table_present(&run(backend, &ARGV_TABLES, Vec::new())?)?;
    if present && !read_elements(backend)?.is_empty() {
        return Err(Rejected::new("block_already_active"));
    }
    let at = Reading { now: ctx.now, trusted: ctx.time_trusted };
    let target = addr.to_string();
    if let Some(gate) = gate.as_deref_mut() {
        // A block the breaker would refuse does not use up the day's one.
        gate.check(ContainmentClass::AddressBlock, &target, at)?;
    }
    ctx.day_slots.take(ctx.now.div_euclid(86_400), admitted.digest())?;
    let reservation = match gate.as_deref_mut() {
        Some(gate) => Some(gate.reserve(ContainmentClass::AddressBlock, &target, at)?),
        None => None,
    };
    let put = put_block(backend, addr, seconds);
    if let (Some(gate), Some(reservation)) = (gate, reservation) {
        gate.settle(reservation, crate::blockapply::block_outcome(&put), at);
    }
    put.map(|read_back| BlockReceipt {
        address: addr,
        seconds,
        ends_at: ctx.now.saturating_add(i64::from(seconds)),
        authorisation: admitted.digest().clone(),
        read_back,
    })
    .map_err(Rejected::new)
}

/// Change the firewall: make the table if it is missing, add the element, read it back.
fn put_block(backend: &mut dyn CommandBackend, addr: Ipv4Addr, seconds: u32) -> Result<Element, &'static str> {
    if !ensure_table(backend).map_err(|e| e.code())?.is_empty() {
        return Err("block_already_active");
    }
    let withdraw = |backend: &mut dyn CommandBackend, code| match unblock(backend, addr) {
        Ok(_) => code,
        Err(_) => crate::blockapply::MAY_BE_IN_FORCE,
    };
    if let Err(e) = run(backend, &ARGV_APPLY, add_script(addr, seconds).into_bytes()) {
        return Err(withdraw(backend, e.code()));
    }
    let back = read_elements(backend);
    let found = back.as_ref().ok().and_then(|els| {
        els.iter().copied().find(|e| e.address == addr && e.timeout == u64::from(seconds) && (1..=u64::from(seconds)).contains(&e.expires))
    });
    match (found, back.as_ref().map(Vec::len)) {
        (Some(read_back), Ok(1)) => Ok(read_back),
        _ => Err(withdraw(backend, "block_readback_failed")),
    }
}

/// What [`unblock`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unblocked {
    /// The element was removed.
    Removed,
    /// It was not there (already expired, or never added).
    AlreadyGone,
}

/// Remove one address from our set. Always allowed, unsigned and uncapped, like release.
pub fn unblock(backend: &mut dyn CommandBackend, addr: Ipv4Addr) -> Result<Unblocked, Rejected> {
    if !parse_table_present(&run(backend, &ARGV_TABLES, Vec::new())?)? {
        return Ok(Unblocked::AlreadyGone);
    }
    if !read_elements(backend)?.iter().any(|e| e.address == addr) {
        return Ok(Unblocked::AlreadyGone);
    }
    run(backend, &ARGV_APPLY, delete_script(addr).into_bytes())?;
    if read_elements(backend)?.iter().any(|e| e.address == addr) {
        return Err(Rejected::new("unblock_not_verified"));
    }
    Ok(Unblocked::Removed)
}

#[cfg(test)]
#[path = "hostblock_tests.rs"]
mod tests;
