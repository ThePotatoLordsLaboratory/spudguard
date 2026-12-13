//! The producer of hourly DNS rows ([`super::dns`], `spudguard.dns_device_hour/v1`) from a DNS
//! server's query log, for `spud-network-summary --dns-hours` (binary `spud-dns-hours`).
//!
//! **Where it runs.** Only where query names already are: beside the DNS server's query log (as
//! `spud-dns-counters` does), or offline on an attended copy of an export. It makes no network
//! call and starts no process. What it writes is the row file and its own state: the row file's
//! only texts are the fixed schema, canonical client addresses and at most
//! [`super::dns::MAX_FIRST_SEEN_TOP`] registrable domains per row; no name below the registrable
//! domain, no label, no answer and no other field of the input is ever written or printed.
//!
//! **Input**, one record per line, bounded at [`MAX_INPUT_LINE`] bytes (a longer line is counted
//! and skipped), in time order (see below):
//!
//! - `jsonl`: one JSON object per line, strictly parsed (duplicate keys refused). Two spellings
//!   are read: the query-log table (`sqlite3 -json` lines, with their `[`, `,` and `]`):
//!   `timestamp`, `client_ip`, `qname`, `qtype`, `rcode`; and the DNS server's query-log API
//!   entries: `timestamp`, `clientIpAddress`, `qname`, `qtype`, `rcode`. The five are required
//!   (`qname`, `qtype` and `rcode` may be `null`); `dlid`, `rowNumber`, `protocol`,
//!   `response_type`/`responseType`, `response_rtt`/`responseRtt`, `qclass` and `answer` are
//!   allowed and never read; any other key refuses the line.
//! - `csv`: the exact header `timestamp,client_ip,qname,qtype,rcode`, then five fields per line,
//!   no quoting.
//!
//! Times are UTC: `YYYY-MM-DD HH:MM:SS[.f]` or `YYYY-MM-DDTHH:MM:SS[.f]`, optionally with `Z` or
//! `+00:00`, or whole Unix seconds; any other offset is refused. Query types and response codes are
//! numbers or names (`TXT`, `NULL`, `NxDomain`, `NXDOMAIN`, …); a missing response code is "no
//! answer", never NXDOMAIN.
//!
//! **Hours.** A run covers finished UTC hours only: those before the hour holding
//! `until - settle` (`--until-unix`, default now; `--settle-secs`, default
//! [`DEFAULT_SETTLE_SECS`]), at most `--lookback-hours` back, and not before the state's high-water
//! mark. Records of the unfinished hour, of hours already written and of hours before the window
//! are counted and skipped, and nothing of them reaches the first-seen filter. At the end the
//! high-water mark moves to the end of the window, so a rerun over the same input writes the
//! same bytes (nothing new) and a later run starts where this one stopped.
//!
//! **Order.** Rows of an hour are kept open until a record two hours later arrives; a record of an
//! hour already closed means the input is not in time order (the query-log table read by id, or
//! the API with ascending order, are in order), and the run stops without writing anything
//! (`dns_hours_input_out_of_order`).
//!
//! **Bounded.** At most `max_open` (default and limit [`MAX_OPEN_BUILDERS`]) device-hours open at
//! once, each holding at most [`PRODUCER_UNIQUE_CAP`] distinct registrable domains, plus the
//! 256 KiB first-seen filter (peak RSS of a release build, synthetic input: about 12 MiB for 49
//! devices over a day, about 45 MiB with every open slot full). A record for a further
//! device-hour is counted (`rows_over_cap`) and the run is `partial`. Finished rows older than the
//! output's keep window are counted and dropped as they close (their domains still reach the
//! first-seen filter), and at most [`MAX_OUTPUT_ROWS`] of the newest are held, so a 31-day replay
//! holds no more rows than one output. The input is read once, pinned to the length seen at open,
//! refused above `--max-input-bytes`, and refused (`dns_hours_input_changed`) when its size,
//! times, inode or directory changed while it was read.
//!
//! **Refused input.** A run in which every line with a record was refused (no record used, at
//! least one refused) leaves the high-water mark where it was, so a broken export never skips its
//! hours for good; a CSV input without its header, even an empty one, is refused.
//!
//! **Counts only.** With `counts_only` (`--counts-only`) the rows name no domain at all
//! (`first_seen_top` empty; `first_seen_domains` still counted), so not even a registrable domain
//! leaves the machine the producer runs on. Rows already in the output lose their domains on the
//! first such run, so the file then names none. The D6 rules read counts only; the domains appear
//! only in deviation evidence.
//!
//! **Files.** The output keeps the rows of the last `--keep-hours` (default [`DEFAULT_KEEP_HOURS`])
//! and at most [`MAX_OUTPUT_ROWS`]; every existing line must parse as a row, or the run stops
//! without writing. The output, then the state, are written atomically, owner-only, in private
//! directories of this account (an output written before a lost state write is reproduced
//! exactly by the rerun: the rows are already there and are kept). A file whose bytes would not
//! change is not rewritten. The state ([`ProducerState`]) is a fixed-size private file with a
//! SHA-256 trailer; a damaged one stops the run rather than starting over silently.
#![forbid(unsafe_code)]

use super::dns::{self, DnsHour, DnsHourBuilder, DomainBloom};
use crate::model::normalize_ip;
use serde::Serialize;
use spud_proto::{Value, strict};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const HOUR: u64 = 3_600;

/// Longest input line read, bytes.
pub const MAX_INPUT_LINE: usize = 16_384;
/// Default largest input, bytes.
pub const DEFAULT_MAX_INPUT_BYTES: u64 = 1 << 30;
/// Largest `--max-input-bytes`.
pub const MAX_INPUT_BYTES_LIMIT: u64 = 8 << 30;
/// Distinct registrable domains held per device-hour by the producer.
pub const PRODUCER_UNIQUE_CAP: usize = 512;
/// Most device-hours open at once.
pub const MAX_OPEN_BUILDERS: usize = 1_024;
/// Default seconds an hour is given to settle in the query log before it counts as finished.
pub const DEFAULT_SETTLE_SECS: u64 = 120;
/// Largest settle time.
pub const MAX_SETTLE_SECS: u64 = 3_600;
/// Default hours looked back.
pub const DEFAULT_LOOKBACK_HOURS: u64 = 48;
/// Largest look-back (31 days, for an attended replay).
pub const MAX_LOOKBACK_HOURS: u64 = 744;
/// Default hours of rows kept in the output.
pub const DEFAULT_KEEP_HOURS: u64 = 48;
/// Largest `--keep-hours`.
pub const MAX_KEEP_HOURS: u64 = 168;
/// Most rows in the output (what one summary run uses at most).
pub const MAX_OUTPUT_ROWS: usize = crate::device_profile::MAX_DNS_ROWS;
/// Largest output file read back, bytes.
pub const MAX_OUTPUT_BYTES: u64 = 32 << 20;
/// The state file's first bytes.
pub const STATE_MAGIC: &[u8] = b"spudguard.dns-hours-state/v1\n";
/// The state file's exact length: magic, high-water hour, filter, SHA-256 hex trailer.
pub const STATE_BYTES: usize = STATE_MAGIC.len() + 8 + dns::DOMAIN_BLOOM_STATE_BYTES + 64;
/// The run status line's schema.
pub const RUN_SCHEMA: &str = "spudguard.dns-hours-run/v1";
/// The CSV header.
pub const CSV_HEADER: &str = "timestamp,client_ip,qname,qtype,rcode";

/// Keys read from a JSON record (both spellings of the client address).
const JSON_IGNORED: &[&str] =
    &["dlid", "rowNumber", "protocol", "response_type", "responseType", "response_rtt", "responseRtt", "qclass", "answer"];
/// Longest query name passed on (longer ones count as a query without a usable name).
const MAX_QNAME_BYTES: usize = 1_024;

/// The input's form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputFormat {
    /// One JSON object per line.
    Jsonl,
    /// Header line, then five comma-separated fields.
    Csv,
}

impl InputFormat {
    /// `jsonl` or `csv`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "jsonl" => Some(InputFormat::Jsonl),
            "csv" => Some(InputFormat::Csv),
            _ => None,
        }
    }
}

/// One query record, as read (the name is used once and dropped).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// UTC seconds.
    pub time_unix: u64,
    /// Canonical client address (IPv4-mapped IPv6 as IPv4).
    pub client: IpAddr,
    /// The query name, when there was one.
    pub qname: Option<String>,
    /// Query type (0 when unknown).
    pub qtype: u16,
    /// Response code (255 when there was none or it is not a plain code).
    pub rcode: u8,
}

fn digits(b: &[u8]) -> Option<u64> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    b.iter().try_fold(0u64, |a, d| a.checked_mul(10)?.checked_add(u64::from(d - b'0')))
}

fn days_from_civil(y: u64, m: u64, d: u64) -> Option<u64> {
    // Proleptic Gregorian, years 2000..=2099 only (checked by the caller).
    let y = if m <= 2 { y.checked_sub(1)? } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe).checked_sub(719_468)
}

fn days_in_month(y: u64, m: u64) -> u64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400) => 29,
        _ => 28,
    }
}

/// Earliest and latest accepted times (2000-01-01 and 2100-01-01 UTC).
const TIME_RANGE: std::ops::Range<u64> = 946_684_800..4_102_444_800;

/// A UTC time: see the module notes. Fractions are dropped.
pub fn parse_time(text: &str) -> Result<u64, &'static str> {
    const BAD: &str = "dns_in_time";
    let b = text.as_bytes();
    if b.len() < 19 || b.len() > 40 {
        return Err(BAD);
    }
    let sep = |i: usize, want: &[u8]| b.get(i).is_some_and(|c| want.contains(c));
    if !(sep(4, b"-") && sep(7, b"-") && sep(10, b" T") && sep(13, b":") && sep(16, b":")) {
        return Err(BAD);
    }
    let num = |r: std::ops::Range<usize>| b.get(r).and_then(digits).ok_or(BAD);
    let (y, mo, d, h, mi, s) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    let mut rest = b.get(19..).unwrap_or_default();
    if let Some(r) = rest.strip_prefix(b".") {
        let n = r.iter().take_while(|c| c.is_ascii_digit()).count();
        if !(1..=9).contains(&n) {
            return Err(BAD);
        }
        rest = r.get(n..).unwrap_or_default();
    }
    match rest {
        b"" | b"Z" | b"+00:00" => {}
        [b'+' | b'-', ..] => return Err("dns_in_time_zone"),
        _ => return Err(BAD),
    }
    if !(2000..=2099).contains(&y) || !(1..=12).contains(&mo) || d == 0 || d > days_in_month(y, mo) || h > 23 || mi > 59 || s > 59 {
        return Err(BAD);
    }
    let t = days_from_civil(y, mo, d).ok_or(BAD)? * 86_400 + h * 3_600 + mi * 60 + s;
    TIME_RANGE.contains(&t).then_some(t).ok_or(BAD)
}

fn token_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A query type name: `TXT` 16, `NULL` 10, `TYPEn` n, any other name 0.
fn qtype_named(s: &str) -> Option<u16> {
    if !token_ok(s) {
        return None;
    }
    let up = s.to_ascii_uppercase();
    Some(match up.as_str() {
        "TXT" => dns::QTYPE_TXT,
        "NULL" => dns::QTYPE_NULL,
        other => other.strip_prefix("TYPE").and_then(|n| digits(n.as_bytes())).and_then(|n| u16::try_from(n).ok()).unwrap_or(0),
    })
}

/// A response code name: NXDOMAIN 3, the other plain codes their numbers, anything else 255.
fn rcode_named(s: &str) -> Option<u8> {
    if !token_ok(s) {
        return None;
    }
    Some(match s.to_ascii_lowercase().as_str() {
        "noerror" => 0,
        "formaterror" | "formerr" => 1,
        "serverfailure" | "servfail" => 2,
        "nxdomain" | "nameerror" => dns::RCODE_NXDOMAIN,
        "notimplemented" | "notimp" => 4,
        "refused" => 5,
        _ => 255,
    })
}

fn rcode_number(n: u64) -> Option<u8> {
    (n <= 65_535).then(|| u8::try_from(n).unwrap_or(255))
}

fn client_of(s: &str) -> Result<IpAddr, &'static str> {
    if s.len() > 64 {
        return Err("dns_in_client");
    }
    s.parse::<IpAddr>().map(normalize_ip).map_err(|_| "dns_in_client")
}

fn qname_of(s: &str) -> Option<String> {
    (s.len() <= MAX_QNAME_BYTES).then(|| s.to_owned())
}

/// One JSON line: `Ok(None)` for a line with nothing on it (or only `[`, `,`, `]`).
pub fn parse_json_line(raw: &[u8]) -> Result<Option<Query>, &'static str> {
    let mut t = raw.trim_ascii();
    t = t.strip_prefix(b"[").unwrap_or(t).trim_ascii();
    t = t.strip_suffix(b"]").unwrap_or(t).trim_ascii();
    t = t.strip_suffix(b",").unwrap_or(t).trim_ascii();
    if t.is_empty() {
        return Ok(None);
    }
    let limits = strict::Limits::with_max_bytes(MAX_INPUT_LINE).max_depth(2);
    let v = strict::parse(t, &limits).map_err(|_| "dns_in_json")?;
    let m = v.as_object().ok_or("dns_in_json")?;
    let (mut time, mut client, mut qname, mut qtype, mut rcode) = (None, None, None, None, None);
    for (k, val) in m {
        let slot = match k.as_str() {
            "timestamp" => &mut time,
            "client_ip" | "clientIpAddress" => &mut client,
            "qname" => &mut qname,
            "qtype" => &mut qtype,
            "rcode" => &mut rcode,
            other if JSON_IGNORED.contains(&other) => continue,
            _ => return Err("dns_in_unknown_key"),
        };
        if slot.replace(val).is_some() {
            return Err("dns_in_key_twice");
        }
    }
    let (Some(time), Some(client), Some(qname), Some(qtype), Some(rcode)) = (time, client, qname, qtype, rcode) else {
        return Err("dns_in_missing_key");
    };
    let time_unix = match time {
        Value::String(s) => parse_time(s)?,
        Value::Number(_) => time.as_u64().filter(|t| TIME_RANGE.contains(t)).ok_or("dns_in_time")?,
        _ => return Err("dns_in_time"),
    };
    let client = client_of(client.as_str().ok_or("dns_in_client")?)?;
    let qname = match qname {
        Value::Null => None,
        Value::String(s) => qname_of(s),
        _ => return Err("dns_in_qname"),
    };
    let qtype = match qtype {
        Value::Null => 0,
        Value::Number(_) => qtype.as_u64().and_then(|n| u16::try_from(n).ok()).ok_or("dns_in_qtype")?,
        Value::String(s) => match digits(s.as_bytes()) {
            Some(n) => u16::try_from(n).map_err(|_| "dns_in_qtype")?,
            None => qtype_named(s).ok_or("dns_in_qtype")?,
        },
        _ => return Err("dns_in_qtype"),
    };
    let rcode = match rcode {
        Value::Null => 255,
        Value::Number(_) => rcode.as_u64().and_then(rcode_number).ok_or("dns_in_rcode")?,
        Value::String(s) => match digits(s.as_bytes()) {
            Some(n) => rcode_number(n).ok_or("dns_in_rcode")?,
            None => rcode_named(s).ok_or("dns_in_rcode")?,
        },
        _ => return Err("dns_in_rcode"),
    };
    Ok(Some(Query { time_unix, client, qname, qtype, rcode }))
}

/// One CSV data line (after the header): `Ok(None)` for an empty line.
pub fn parse_csv_line(raw: &[u8]) -> Result<Option<Query>, &'static str> {
    let line = std::str::from_utf8(raw).map_err(|_| "dns_in_csv")?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.trim().is_empty() {
        return Ok(None);
    }
    if line.contains('"') {
        return Err("dns_in_csv");
    }
    let f: Vec<&str> = line.split(',').collect();
    let [time, client, qname, qtype, rcode] = f.as_slice() else { return Err("dns_in_csv") };
    let time_unix = match digits(time.as_bytes()) {
        Some(t) if TIME_RANGE.contains(&t) => t,
        Some(_) => return Err("dns_in_time"),
        None => parse_time(time)?,
    };
    let client = client_of(client)?;
    let qname = if qname.is_empty() { None } else { qname_of(qname) };
    let qtype = match (qtype.is_empty(), digits(qtype.as_bytes())) {
        (true, _) => 0,
        (false, Some(n)) => u16::try_from(n).map_err(|_| "dns_in_qtype")?,
        (false, None) => qtype_named(qtype).ok_or("dns_in_qtype")?,
    };
    let rcode = match (rcode.is_empty(), digits(rcode.as_bytes())) {
        (true, _) => 255,
        (false, Some(n)) => rcode_number(n).ok_or("dns_in_rcode")?,
        (false, None) => rcode_named(rcode).ok_or("dns_in_rcode")?,
    };
    Ok(Some(Query { time_unix, client, qname, qtype, rcode }))
}

/// The producer's state between runs: the first-seen filter and the end of the last hour
/// written.
#[derive(Clone, Debug)]
pub struct ProducerState {
    /// The site's thirty-day first-seen filter.
    pub bloom: DomainBloom,
    /// Hours before this are done.
    pub high_water_hour_unix: u64,
}

impl ProducerState {
    /// A fresh state: a filter keyed by `seed` starting on the UTC day of `start_unix`.
    pub fn fresh(seed: u64, start_unix: u64) -> Self {
        let day = i64::try_from(start_unix / 86_400).unwrap_or(i64::MAX);
        ProducerState { bloom: DomainBloom::new(seed, day), high_water_hour_unix: 0 }
    }

    /// The file bytes: magic, high-water hour (little-endian), filter, SHA-256 hex of all before.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STATE_BYTES);
        out.extend_from_slice(STATE_MAGIC);
        out.extend_from_slice(&self.high_water_hour_unix.to_le_bytes());
        out.extend_from_slice(&self.bloom.to_bytes());
        let digest = spud_proto::digest::sha256_hex(&out);
        out.extend_from_slice(digest.as_str().as_bytes());
        out
    }

    /// Read [`Self::encode`]'s bytes strictly.
    pub fn decode(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() != STATE_BYTES {
            return Err("dns_hours_state_size");
        }
        let (body, trailer) = raw.split_at(STATE_BYTES - 64);
        if spud_proto::digest::sha256_hex(body).as_str().as_bytes() != trailer {
            return Err("dns_hours_state_digest");
        }
        let rest = body.strip_prefix(STATE_MAGIC).ok_or("dns_hours_state_format")?;
        let (hw, bloom) = rest.split_at(8);
        let high_water_hour_unix = u64::from_le_bytes(hw.try_into().map_err(|_| "dns_hours_state_format")?);
        if !high_water_hour_unix.is_multiple_of(HOUR) {
            return Err("dns_hours_state_format");
        }
        let bloom = DomainBloom::from_bytes(bloom).ok_or("dns_hours_state_format")?;
        Ok(ProducerState { bloom, high_water_hour_unix })
    }
}

/// How a run is bounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProducerConfig {
    /// The run's "now", UTC seconds.
    pub until_unix: u64,
    /// Seconds an hour is given to settle.
    pub settle_secs: u64,
    /// Hours looked back.
    pub lookback_hours: u64,
    /// Distinct registrable domains held per device-hour.
    pub unique_cap: usize,
    /// Most device-hours open at once.
    pub max_open: usize,
}

impl ProducerConfig {
    /// The defaults for a run at `until_unix`.
    pub fn new(until_unix: u64) -> Self {
        ProducerConfig {
            until_unix,
            settle_secs: DEFAULT_SETTLE_SECS,
            lookback_hours: DEFAULT_LOOKBACK_HOURS,
            unique_cap: PRODUCER_UNIQUE_CAP,
            max_open: MAX_OPEN_BUILDERS,
        }
    }

    /// Every bound in range.
    pub fn validate(&self) -> Result<(), &'static str> {
        let ok = self.settle_secs <= MAX_SETTLE_SECS
            && (1..=MAX_LOOKBACK_HOURS).contains(&self.lookback_hours)
            && (1..=dns::MAX_UNIQUE_PER_HOUR).contains(&self.unique_cap)
            && (1..=MAX_OPEN_BUILDERS).contains(&self.max_open)
            && TIME_RANGE.contains(&self.until_unix);
        ok.then_some(()).ok_or("dns_hours_argument_invalid")
    }

    /// The first unfinished hour: the window ends here.
    pub fn end_hour(&self) -> u64 {
        let t = self.until_unix.saturating_sub(self.settle_secs);
        t - t % HOUR
    }

    /// The window's first hour.
    pub fn start_hour(&self) -> u64 {
        self.end_hour().saturating_sub(self.lookback_hours.saturating_mul(HOUR))
    }
}

/// What a run read and made. Only counts and fixed codes.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct ProducerFacts {
    /// Input lines seen (blank ones included).
    pub lines: u64,
    /// Records turned into counts.
    pub queries_used: u64,
    /// Lines refused, by code (`dns_in_*`, `dns_in_line_too_long`).
    pub lines_refused: BTreeMap<&'static str, u64>,
    /// Records of hours already written (before the high-water mark).
    pub records_already_done: u64,
    /// Records of the unfinished hour (or later).
    pub records_unfinished_hour: u64,
    /// Records before the look-back window.
    pub records_too_old: u64,
    /// Records for a device-hour beyond the open cap.
    pub records_over_cap: u64,
    /// Most device-hours open at once.
    pub open_peak: u64,
    /// Most distinct registrable domains held at once.
    pub held_domains_peak: u64,
    /// Rows made (those dropped before output included).
    pub rows_made: u64,
    /// Rows made but dropped as they closed: older than the output's keep window, or past the
    /// newest [`MAX_OUTPUT_ROWS`].
    pub rows_pruned_before_emit: u64,
    /// Distinct devices in the rows passed on.
    pub devices: u64,
    /// True when every line with a record was refused, so the high-water mark was not moved.
    pub high_water_held: bool,
}

/// Turns query records into rows; see the module notes.
pub struct Producer {
    cfg: ProducerConfig,
    state: ProducerState,
    end_hour: u64,
    start_hour: u64,
    open: BTreeMap<(u64, IpAddr), DnsHourBuilder>,
    latest_hour: Option<u64>,
    keep_from_hour: u64,
    done: std::collections::VecDeque<DnsHour>,
    held: usize,
    csv_header_seen: bool,
    facts: ProducerFacts,
}

impl Producer {
    /// A producer for one run.
    pub fn new(cfg: ProducerConfig, state: ProducerState) -> Result<Self, &'static str> {
        cfg.validate()?;
        let (end_hour, start_hour) = (cfg.end_hour(), cfg.start_hour());
        Ok(Producer {
            cfg,
            state,
            end_hour,
            start_hour,
            open: BTreeMap::new(),
            latest_hour: None,
            keep_from_hour: 0,
            done: std::collections::VecDeque::new(),
            held: 0,
            csv_header_seen: false,
            facts: ProducerFacts::default(),
        })
    }

    /// Drop finished rows of hours before `hour` as they close (they still teach the first-seen
    /// filter); [`run`] passes the output's keep window.
    pub fn keep_rows_from(mut self, hour: u64) -> Self {
        self.keep_from_hour = hour;
        self
    }

    fn refuse(&mut self, code: &'static str) {
        *self.facts.lines_refused.entry(code).or_insert(0) += 1;
    }

    /// One input line (`None`: longer than [`MAX_INPUT_LINE`]). An error stops the run.
    pub fn line(&mut self, raw: Option<&[u8]>, format: InputFormat) -> Result<(), &'static str> {
        self.facts.lines += 1;
        let Some(raw) = raw else {
            self.refuse("dns_in_line_too_long");
            return Ok(());
        };
        let parsed = match format {
            InputFormat::Jsonl => parse_json_line(raw),
            InputFormat::Csv if !self.csv_header_seen => {
                let t = raw.trim_ascii();
                if t.is_empty() {
                    return Ok(());
                }
                if t != CSV_HEADER.as_bytes() {
                    return Err("dns_hours_csv_header");
                }
                self.csv_header_seen = true;
                return Ok(());
            }
            InputFormat::Csv => parse_csv_line(raw),
        };
        match parsed {
            Ok(Some(q)) => self.query(q),
            Ok(None) => Ok(()),
            Err(code) => {
                self.refuse(code);
                Ok(())
            }
        }
    }

    /// One record. An error (input out of order) stops the run.
    pub fn query(&mut self, q: Query) -> Result<(), &'static str> {
        let hour = q.time_unix - q.time_unix % HOUR;
        if hour >= self.end_hour {
            self.facts.records_unfinished_hour += 1;
            return Ok(());
        }
        if hour < self.state.high_water_hour_unix {
            self.facts.records_already_done += 1;
            return Ok(());
        }
        if hour < self.start_hour {
            self.facts.records_too_old += 1;
            return Ok(());
        }
        match self.latest_hour {
            Some(l) if hour.saturating_add(HOUR) < l => return Err("dns_hours_input_out_of_order"),
            Some(l) if hour <= l => {}
            _ => {
                self.latest_hour = Some(hour);
                self.flush_before(hour.saturating_sub(HOUR));
            }
        }
        let client = normalize_ip(q.client);
        let key = (hour, client);
        if !self.open.contains_key(&key) {
            if self.open.len() >= self.cfg.max_open {
                self.facts.records_over_cap += 1;
                return Ok(());
            }
            self.open.insert(key, DnsHourBuilder::with_unique_cap(client, hour, self.cfg.unique_cap));
            self.facts.open_peak = self.facts.open_peak.max(self.open.len() as u64);
        }
        let Some(b) = self.open.get_mut(&key) else { return Ok(()) };
        let before = b.held_domains();
        b.observe(q.qname.as_deref().unwrap_or(""), q.qtype, q.rcode, &mut self.state.bloom);
        self.held = self.held.saturating_add(b.held_domains()).saturating_sub(before);
        self.facts.held_domains_peak = self.facts.held_domains_peak.max(self.held as u64);
        self.facts.queries_used += 1;
        Ok(())
    }

    /// Close every device-hour before `cut`.
    fn flush_before(&mut self, cut: u64) {
        let keep = self.open.split_off(&(cut, IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        let closed = std::mem::replace(&mut self.open, keep);
        for b in closed.into_values() {
            self.held = self.held.saturating_sub(b.held_domains());
            self.facts.rows_made += 1;
            let row = b.finish();
            if row.hour_start_unix < self.keep_from_hour {
                self.facts.rows_pruned_before_emit += 1;
                continue;
            }
            // Rows close in (hour, device) order, so the front is the oldest.
            self.done.push_back(row);
            if self.done.len() > MAX_OUTPUT_ROWS {
                self.done.pop_front();
                self.facts.rows_pruned_before_emit += 1;
            }
        }
    }

    /// The rows (hour, then device order), the state to save and the facts.
    pub fn finish(mut self) -> (Vec<DnsHour>, ProducerState, ProducerFacts) {
        self.flush_before(u64::MAX);
        let mut done = Vec::from(std::mem::take(&mut self.done));
        done.sort_by_key(|r| (r.hour_start_unix, r.device));
        self.facts.devices = done.iter().map(|r| r.device).collect::<BTreeSet<_>>().len() as u64;
        // Every record line refused: keep the mark, so a fixed export is read for these hours.
        self.facts.high_water_held = self.facts.queries_used == 0 && !self.facts.lines_refused.is_empty();
        if !self.facts.high_water_held {
            self.state.high_water_hour_unix = self.state.high_water_hour_unix.max(self.end_hour);
        }
        (done, self.state, self.facts)
    }

    /// The window's first unfinished hour.
    pub fn end_hour(&self) -> u64 {
        self.end_hour
    }
}

/// What the output merge kept, added and dropped.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct MergeFacts {
    /// Rows already in the output and kept.
    pub rows_kept: u64,
    /// New rows added.
    pub rows_added: u64,
    /// Rows dropped as older than the keep window.
    pub rows_pruned_age: u64,
    /// Oldest rows dropped to stay within [`MAX_OUTPUT_ROWS`].
    pub rows_pruned_cap: u64,
    /// New rows whose device and hour were already in the output (the existing row kept).
    pub rows_conflict: u64,
    /// Rows in the output now.
    pub rows_total: u64,
}

/// Parse an existing output strictly: every non-empty line must be a row; repeated keys refused.
pub fn parse_output(existing: &[u8]) -> Result<BTreeMap<(u64, IpAddr), DnsHour>, &'static str> {
    let mut rows = BTreeMap::new();
    for line in existing.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let row = dns::parse_dns_hour(line).map_err(|_| "dns_hours_output_invalid")?;
        if rows.insert((row.hour_start_unix, row.device), row).is_some() {
            return Err("dns_hours_output_invalid");
        }
    }
    Ok(rows)
}

/// The new output: existing rows of hours from `keep_from_hour`, plus the new rows, oldest
/// dropped past [`MAX_OUTPUT_ROWS`]; one row per line in hour, then device order.
pub fn merge_output(mut rows: BTreeMap<(u64, IpAddr), DnsHour>, new_rows: Vec<DnsHour>, keep_from_hour: u64) -> (Vec<u8>, MergeFacts) {
    let mut f = MergeFacts::default();
    let before = rows.len();
    rows.retain(|(hour, _), _| *hour >= keep_from_hour);
    f.rows_pruned_age = (before - rows.len()) as u64;
    f.rows_kept = rows.len() as u64;
    for r in new_rows {
        if r.hour_start_unix < keep_from_hour {
            f.rows_pruned_age += 1;
            continue;
        }
        match rows.entry((r.hour_start_unix, r.device)) {
            std::collections::btree_map::Entry::Occupied(_) => f.rows_conflict += 1,
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(r);
                f.rows_added += 1;
            }
        }
    }
    while rows.len() > MAX_OUTPUT_ROWS {
        rows.pop_first();
        f.rows_pruned_cap += 1;
    }
    f.rows_total = rows.len() as u64;
    let mut out = Vec::new();
    for r in rows.values() {
        out.extend_from_slice(&dns::encode_dns_hour(r));
        out.push(b'\n');
    }
    (out, f)
}

/// Where the input comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputSource {
    /// Standard input.
    Stdin,
    /// An absolute path.
    File(PathBuf),
}

/// One run's files and bounds.
#[derive(Clone, Debug)]
pub struct RunOptions {
    /// The query log.
    pub input: InputSource,
    /// Its form.
    pub format: InputFormat,
    /// The producer's state file.
    pub state: PathBuf,
    /// The row file.
    pub output: PathBuf,
    /// The window.
    pub cfg: ProducerConfig,
    /// Hours of rows kept in the output.
    pub keep_hours: u64,
    /// Largest input.
    pub max_input_bytes: u64,
    /// Write no domain names (see the module notes).
    pub counts_only: bool,
}

/// The run's status line.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RunStatus {
    /// [`RUN_SCHEMA`].
    pub schema: &'static str,
    /// `ok`, or `partial` when records were over the cap or lines were refused.
    pub status: &'static str,
    /// `fresh` or `loaded`.
    pub state: &'static str,
    /// The window: first hour and first unfinished hour.
    pub window_from_unix: u64,
    /// See `window_from_unix`.
    pub window_to_unix: u64,
    /// High-water mark before and after.
    pub high_water_before_unix: u64,
    /// See `high_water_before_unix`.
    pub high_water_after_unix: u64,
    /// Input bytes read.
    pub input_bytes: u64,
    /// What was read and made.
    pub producer: ProducerFacts,
    /// What the output kept and added.
    pub output: MergeFacts,
    /// Whether the output file was rewritten (false: its bytes were already these).
    pub output_written: bool,
    /// Whether the state file was rewritten.
    pub state_written: bool,
}

fn absolute(p: &Path) -> Result<(), &'static str> {
    let no_parent = !p.components().any(|c| c == std::path::Component::ParentDir);
    (p.is_absolute() && p.file_name().is_some() && no_parent).then_some(()).ok_or("dns_hours_path_not_absolute")
}

/// Each directory above `path`, root first, with its `(dev, ino)` as seen without following a
/// final symbolic link.
fn ancestry(path: &Path) -> Result<Vec<(u64, u64)>, &'static str> {
    path.ancestors()
        .skip(1)
        .filter(|a| !a.as_os_str().is_empty())
        .map(|a| std::fs::symlink_metadata(a).map(|m| (m.dev(), m.ino())).map_err(|_| "dns_hours_input_unreadable"))
        .collect()
}

/// What must not change while the input is read.
fn input_mark(m: &std::fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec())
}

fn private_parent(p: &Path, code: &'static str) -> Result<(), &'static str> {
    let parent = p.parent().ok_or(code)?;
    spud_store::fs::check_private_dir(parent).map(|_| ()).map_err(|_| code)
}

/// The input file: a regular, single-link file owned by root or this account, not writable by
/// group or others and without set-id or sticky bits, in a directory with the same owners and no
/// group/other write; at most `max` bytes; read once up to the length seen at open. The
/// directories above it must be the same ones before and after the open, and the file's size,
/// times and inode, and its name, the same before and after the read.
fn read_input_file(path: &Path, max: u64, f: &mut dyn FnMut(Option<&[u8]>)) -> Result<u64, &'static str> {
    let me = spud_store::fs::current_uid();
    let trusted = |uid: u32| uid == 0 || uid == me;
    let parent = path.parent().ok_or("dns_hours_input_unsafe")?;
    let ancestors = ancestry(path)?;
    let pm = std::fs::symlink_metadata(parent).map_err(|_| "dns_hours_input_unreadable")?;
    if !pm.is_dir() || !trusted(pm.uid()) || pm.mode() & 0o022 != 0 {
        return Err("dns_hours_input_unsafe");
    }
    let file = spud_store::fs::open_regular_reader(path).map_err(|e| match e {
        spud_store::StoreError::Missing => "dns_hours_input_unreadable",
        _ => "dns_hours_input_unsafe",
    })?;
    let pm2 = std::fs::symlink_metadata(parent).map_err(|_| "dns_hours_input_unsafe")?;
    if (pm2.dev(), pm2.ino()) != (pm.dev(), pm.ino()) || ancestry(path).map_err(|_| "dns_hours_input_unsafe")? != ancestors {
        return Err("dns_hours_input_unsafe");
    }
    let m = file.metadata().map_err(|_| "dns_hours_input_unreadable")?;
    if !m.is_file() || m.nlink() != 1 || !trusted(m.uid()) || m.mode() & 0o7022 != 0 {
        return Err("dns_hours_input_unsafe");
    }
    if m.len() > max {
        return Err("dns_hours_input_too_large");
    }
    let mut reader = BufReader::with_capacity(64 * 1024, (&file).take(m.len()));
    crate::network_summary::for_each_line(&mut reader, MAX_INPUT_LINE, f).map_err(|_| "dns_hours_input_unreadable")?;
    let left = reader.into_inner().limit();
    if left != 0 {
        return Err("dns_hours_input_changed");
    }
    let m2 = file.metadata().map_err(|_| "dns_hours_input_changed")?;
    let named = std::fs::symlink_metadata(path).map_err(|_| "dns_hours_input_changed")?;
    if input_mark(&m2) != input_mark(&m) || (named.dev(), named.ino()) != (m.dev(), m.ino()) {
        return Err("dns_hours_input_changed");
    }
    Ok(m.len())
}

fn read_input_stream(input: impl Read, max: u64, f: &mut dyn FnMut(Option<&[u8]>)) -> Result<u64, &'static str> {
    let mut reader = BufReader::with_capacity(64 * 1024, input.take(max.saturating_add(1)));
    crate::network_summary::for_each_line(&mut reader, MAX_INPUT_LINE, f).map_err(|_| "dns_hours_input_unreadable")?;
    let read = max.saturating_add(1) - reader.into_inner().limit();
    if read > max {
        return Err("dns_hours_input_too_large");
    }
    Ok(read)
}

fn write_if_changed(path: &Path, bytes: &[u8], before: Option<&[u8]>, code: &'static str) -> Result<bool, &'static str> {
    if before == Some(bytes) {
        return Ok(false);
    }
    spud_store::fs::write_private_file_atomic(path, bytes).map_err(|_| code)?;
    Ok(true)
}

/// One run; `stdin` is read for [`InputSource::Stdin`]; `seed` keys a fresh state's filter.
pub fn run(opts: &RunOptions, stdin: &mut dyn Read, seed: u64) -> Result<RunStatus, &'static str> {
    opts.cfg.validate()?;
    if !(1..=MAX_KEEP_HOURS).contains(&opts.keep_hours) || !(1..=MAX_INPUT_BYTES_LIMIT).contains(&opts.max_input_bytes) {
        return Err("dns_hours_argument_invalid");
    }
    absolute(&opts.state)?;
    absolute(&opts.output)?;
    let mut inputs = Vec::new();
    if let InputSource::File(p) = &opts.input {
        absolute(p)?;
        inputs.push(p.clone());
    }
    // The state, the output and the input never name one another, nor any temporary name of the
    // two files written.
    let mut state_others = inputs.clone();
    state_others.push(opts.output.clone());
    if crate::paths::state_family_clashes(&opts.state, &state_others, std::slice::from_ref(&opts.output))
        || crate::paths::state_family_clashes(&opts.output, &inputs, &[])
    {
        return Err("dns_hours_paths_clash");
    }
    private_parent(&opts.state, "dns_hours_state_parent_not_private")?;
    private_parent(&opts.output, "dns_hours_output_parent_not_private")?;

    let rule = spud_store::fs::ModeRule::OwnerOnly;
    let state_before = match spud_store::fs::read_private_file_bounded(&opts.state, STATE_BYTES as u64, rule) {
        Ok(b) => Some(b),
        Err(spud_store::StoreError::Missing) => None,
        Err(_) => return Err("dns_hours_state_unreadable"),
    };
    let (mut state, state_label) = match &state_before {
        Some(b) => (ProducerState::decode(b)?, "loaded"),
        None => (ProducerState::fresh(seed, opts.cfg.start_hour()), "fresh"),
    };
    let output_before = match spud_store::fs::read_private_file_bounded(&opts.output, MAX_OUTPUT_BYTES, rule) {
        Ok(b) => Some(b),
        Err(spud_store::StoreError::Missing) => None,
        Err(_) => return Err("dns_hours_output_unreadable"),
    };
    let mut existing = parse_output(output_before.as_deref().unwrap_or_default())?;

    let high_water_before = state.high_water_hour_unix;
    let end_hour = opts.cfg.end_hour();
    // A mark further ahead than the window is long is no earlier run of this log: it was saved while
    // the clock was ahead. Kept, every record until that time would count as already done and no row
    // would be made. The window is read again; rows already in the output stay as they are.
    if state.high_water_hour_unix > end_hour.saturating_add(opts.cfg.lookback_hours.saturating_mul(HOUR)) {
        state.high_water_hour_unix = opts.cfg.start_hour();
    }
    let resumed_from = state.high_water_hour_unix;
    let keep_from = end_hour.saturating_sub(opts.keep_hours.saturating_mul(HOUR));
    let mut producer = Producer::new(opts.cfg.clone(), state)?.keep_rows_from(keep_from);
    let mut fatal: Option<&'static str> = None;
    let mut feed = |line: Option<&[u8]>| {
        if fatal.is_none()
            && let Err(code) = producer.line(line, opts.format)
        {
            fatal = Some(code);
        }
    };
    let input_bytes = match &opts.input {
        InputSource::File(p) => read_input_file(p, opts.max_input_bytes, &mut feed)?,
        InputSource::Stdin => read_input_stream(stdin, opts.max_input_bytes, &mut feed)?,
    };
    if let Some(code) = fatal {
        return Err(code);
    }
    if opts.format == InputFormat::Csv && !producer.csv_header_seen {
        return Err("dns_hours_csv_header");
    }
    let (mut rows, state, facts) = producer.finish();
    if opts.counts_only {
        // Rows written before by a run with domains lose them too: the file then names none.
        rows.iter_mut().chain(existing.values_mut()).for_each(|r| r.first_seen_top.clear());
    }
    let (bytes, merge) = merge_output(existing, rows, keep_from);
    // The output first: a state saved without its rows would skip those hours for good.
    let output_written = write_if_changed(&opts.output, &bytes, output_before.as_deref(), "dns_hours_output_write_failed")?;
    let state_bytes = state.encode();
    let state_written = write_if_changed(&opts.state, &state_bytes, state_before.as_deref(), "dns_hours_state_write_failed")?;
    let partial = facts.records_over_cap > 0 || !facts.lines_refused.is_empty();
    Ok(RunStatus {
        schema: RUN_SCHEMA,
        status: if partial { "partial" } else { "ok" },
        state: state_label,
        window_from_unix: opts.cfg.start_hour().max(resumed_from),
        window_to_unix: end_hour,
        high_water_before_unix: high_water_before,
        high_water_after_unix: state.high_water_hour_unix,
        input_bytes,
        producer: facts,
        output: merge,
        output_written,
        state_written,
    })
}

pub mod testing;

#[cfg(test)]
mod tests;
