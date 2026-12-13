//! DNS counters per client address and hour, made **on the DNS machine** :
//! no query name ever leaves it, and none appears in any output.
//!
//! **Producer** (`spud-dns-counters`, run on the DNS machine, for example by the restricted
//! export's `counters-v1` command): reads the hour's query-log rows on standard input, one JSON
//! object per line (`{"timestamp": TEXT, "client_ip": TEXT, "qname": TEXT|null, "qtype": INT|null}`;
//! the lines of `sqlite3 -json` are accepted as they are, with their `[`, `,` and `]`), and writes
//! one counters document ([`SCHEMA`]) on standard output. Per client address:
//! - `queries`: rows in the hour;
//! - `long_names`: names longer than `long_name_threshold` characters;
//! - `parent_zones`: distinct parent zones, approximated as the name's last two labels (not a
//!   public-suffix list), counted with a per-run keyed hash held in memory only, capped at
//!   [`MAX_ZONES_PER_CLIENT`] (`parent_zones_capped`);
//! - `txt`: text-record lookups (query type 16);
//! - `list_matches`: for each configured list, how many names were on it (the name itself or a
//!   parent of it). Only the list's id is exported, never the name or the list entry.
//!
//! **What can come out.** The document's only strings are the fixed schema, client addresses
//! (in canonical form) and list ids, which are 1 to 32 of `a-z 0-9 _ -` (no dot, so no name can
//! be one). [`check_document`] enforces exactly this shape, and the fetcher refuses any document
//! that does not pass it before anything is written.
//!
//! **Readers.** A new record type in its own output file: today's `spud-ingest` and `spudd` do not
//! read it, and the DNS summary document the receiver reads is unchanged.

use serde::Deserialize;
use spud_proto::{Map, Value, strict};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::BuildHasher;
use std::io::BufRead;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "spudguard.dns-counters.v1";
/// Distinct parent zones remembered per client before the count is capped.
pub const MAX_ZONES_PER_CLIENT: usize = 4096;
/// Largest client count in one document (the fetcher's answer limit is 128 KiB).
pub const MAX_CLIENTS: usize = 512;
pub const MAX_LISTS: usize = 16;
/// Most entries over all lists.
pub const MAX_LIST_ENTRIES: usize = 200_000;
pub const MAX_LIST_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Longest input line.
pub const MAX_INPUT_LINE: usize = 4096;
pub const MAX_CONFIG_BYTES: u64 = 16 * 1024;
const TXT: i64 = 16;

fn default_threshold() -> usize {
    52
}
fn default_clients() -> usize {
    256
}

/// One list: its id (exported) and its file (one name per line, `#` comments; read on the DNS
/// machine only).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListConfig {
    pub id: String,
    pub file: PathBuf,
}

/// The producer's configuration (a file on the DNS machine).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CountersConfig {
    /// A name longer than this many characters is long (20 to 253).
    #[serde(default = "default_threshold")]
    pub long_name_threshold: usize,
    /// Most client addresses counted (1 to [`MAX_CLIENTS`]); rows of further clients are counted
    /// as dropped.
    #[serde(default = "default_clients")]
    pub max_clients: usize,
    #[serde(default)]
    pub lists: Vec<ListConfig>,
}

/// A list id: 1 to 32 of `a-z 0-9 _ -`.
pub fn is_list_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl CountersConfig {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let c: CountersConfig = serde_json::from_slice(bytes).map_err(|_| "config_invalid")?;
        c.validate()?;
        Ok(c)
    }

    pub fn load(path: &Path) -> Result<Self, &'static str> {
        let (bytes, _) = spud_store::fs::read_trusted_config(path, MAX_CONFIG_BYTES).map_err(|_| "config_unreadable")?;
        Self::parse(&bytes)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !(20..=253).contains(&self.long_name_threshold) || !(1..=MAX_CLIENTS).contains(&self.max_clients) {
            return Err("config_counters_out_of_range");
        }
        if self.lists.len() > MAX_LISTS {
            return Err("config_too_many_lists");
        }
        let mut ids: Vec<&str> = Vec::new();
        for l in &self.lists {
            if !is_list_id(&l.id) || ids.contains(&l.id.as_str()) {
                return Err("config_list_id_invalid");
            }
            ids.push(&l.id);
            if !l.file.is_absolute() {
                return Err("config_path_not_absolute");
            }
        }
        Ok(())
    }
}

/// A name in the form compared: lowercase, without the final dot. `None` for an empty or
/// over-long name.
pub fn normal_name(name: &str) -> Option<String> {
    let n = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    (!n.is_empty() && n.len() <= 253 && !n.chars().any(char::is_control)).then_some(n)
}

/// The parent zone: the last two labels (the name itself when it has fewer).
pub fn parent_zone(name: &str) -> &str {
    let mut dots = name.rmatch_indices('.');
    let _ = dots.next();
    match dots.next() {
        Some((i, _)) => name.get(i + 1..).unwrap_or(name),
        None => name,
    }
}

/// The configured lists, held on the DNS machine only.
#[derive(Default)]
pub struct Lists {
    lists: Vec<(String, HashSet<String>)>,
}

impl Lists {
    /// Read every list file (trusted files: owned by root or this account, not writable by others).
    pub fn load(cfg: &CountersConfig) -> Result<Self, &'static str> {
        let mut lists = Vec::new();
        let mut total = 0usize;
        for l in &cfg.lists {
            let (bytes, _) =
                spud_store::fs::read_trusted_config(&l.file, MAX_LIST_FILE_BYTES).map_err(|_| "list_file_unreadable")?;
            let text = std::str::from_utf8(&bytes).map_err(|_| "list_file_invalid")?;
            let mut set = HashSet::new();
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                set.insert(normal_name(line).ok_or("list_file_invalid")?);
                total += 1;
                if total > MAX_LIST_ENTRIES {
                    return Err("list_file_too_large");
                }
            }
            lists.push((l.id.clone(), set));
        }
        Ok(Lists { lists })
    }

    /// For tests and callers that already hold the entries.
    pub fn from_entries(entries: &[(&str, &[&str])]) -> Self {
        let lists = entries
            .iter()
            .map(|(id, names)| ((*id).to_owned(), names.iter().filter_map(|n| normal_name(n)).collect()))
            .collect();
        Lists { lists }
    }

    pub fn ids(&self) -> Vec<&str> {
        self.lists.iter().map(|(id, _)| id.as_str()).collect()
    }

    /// The ids of the lists holding `name` or one of its parents.
    fn matches<'a>(&'a self, name: &str) -> impl Iterator<Item = usize> + 'a {
        let mut suffixes = vec![name.to_owned()];
        let mut rest = name;
        while let Some((_, parent)) = rest.split_once('.') {
            suffixes.push(parent.to_owned());
            rest = parent;
        }
        self.lists.iter().enumerate().filter(move |(_, (_, set))| suffixes.iter().any(|s| set.contains(s))).map(|(i, _)| i)
    }
}

#[derive(Default)]
struct Client {
    queries: u64,
    long_names: u64,
    zones: HashSet<u64>,
    zones_capped: bool,
    txt: u64,
    matches: Vec<u64>,
}

/// One hour's counters.
pub struct Counter {
    hour_start: i64,
    threshold: usize,
    max_clients: usize,
    hasher: RandomState,
    lists: Lists,
    clients: HashMap<String, Client>,
    rows: u64,
    refused: u64,
    outside: u64,
    dropped: u64,
}

impl Counter {
    /// `hour_start` must be a whole hour (Unix seconds).
    pub fn new(hour_start: i64, cfg: &CountersConfig, lists: Lists) -> Result<Self, &'static str> {
        if hour_start.rem_euclid(3600) != 0 || !(0..=4_102_444_800).contains(&hour_start) {
            return Err("hour_start_invalid");
        }
        Ok(Counter {
            hour_start,
            threshold: cfg.long_name_threshold,
            max_clients: cfg.max_clients,
            hasher: RandomState::new(),
            lists,
            clients: HashMap::new(),
            rows: 0,
            refused: 0,
            outside: 0,
            dropped: 0,
        })
    }

    /// Count one row (an object). Bad rows are counted, never an error.
    pub fn add(&mut self, row: &Value) {
        self.rows += 1;
        let Some((client, time, name, qtype)) = Self::check(row) else {
            self.refused += 1;
            return;
        };
        if !(self.hour_start as f64..(self.hour_start + 3600) as f64).contains(&time) {
            self.outside += 1;
            return;
        }
        if !self.clients.contains_key(&client) && self.clients.len() >= self.max_clients {
            self.dropped += 1;
            return;
        }
        let n_lists = self.lists.lists.len();
        let c = self.clients.entry(client).or_default();
        c.matches.resize(n_lists, 0);
        c.queries += 1;
        if qtype == Some(TXT) {
            c.txt += 1;
        }
        if let Some(name) = name {
            if name.len() > self.threshold {
                c.long_names += 1;
            }
            let zone = self.hasher.hash_one(parent_zone(&name));
            if c.zones.len() < MAX_ZONES_PER_CLIENT {
                c.zones.insert(zone);
            } else if !c.zones.contains(&zone) {
                c.zones_capped = true;
            }
            for i in self.lists.matches(&name) {
                if let Some(m) = c.matches.get_mut(i) {
                    *m += 1;
                }
            }
        }
    }

    fn check(row: &Value) -> Option<(String, f64, Option<String>, Option<i64>)> {
        let m = row.as_object()?;
        if m.len() != 4 {
            return None;
        }
        let client = spud_ingest::netaddr::normalize_ip(m.get("client_ip")?.as_str()?)?;
        let time = crate::dns_fetch::event_time(m.get("timestamp")?.as_str()?).ok()?;
        let name = match m.get("qname")? {
            Value::Null => None,
            Value::String(s) => Some(normal_name(s)?),
            _ => return None,
        };
        let qtype = match m.get("qtype")? {
            Value::Null => None,
            v => Some(spud_ingest::py::int_in(Some(v), 0, 65_535)?),
        };
        Some((client, time, name, qtype))
    }

    /// Read rows from `input`, one object per line (`sqlite3 -json` lines accepted).
    /// A line longer than the limit is refused; no more than the limit of it is ever held.
    pub fn read_lines(&mut self, mut input: impl BufRead) -> Result<(), &'static str> {
        let limits = strict::Limits::with_max_bytes(MAX_INPUT_LINE).max_depth(4);
        let mut line = Vec::new();
        while next_line(&mut input, &mut line).map_err(|_| "input_read_failed")? {
            if line.len() > MAX_INPUT_LINE {
                self.rows += 1;
                self.refused += 1;
                continue;
            }
            let mut t = line.trim_ascii();
            t = t.strip_prefix(b"[").unwrap_or(t).trim_ascii();
            t = t.strip_suffix(b"]").unwrap_or(t).trim_ascii();
            t = t.strip_suffix(b",").unwrap_or(t).trim_ascii();
            if t.is_empty() {
                continue;
            }
            match strict::parse(t, &limits) {
                Ok(v) => self.add(&v),
                Err(_) => {
                    self.rows += 1;
                    self.refused += 1;
                }
            }
        }
        Ok(())
    }

    /// The counters document. Clients in address order.
    pub fn document(&self) -> Value {
        let ids = self.lists.ids();
        let clients: BTreeMap<&String, &Client> = self.clients.iter().collect();
        let items = clients
            .into_iter()
            .map(|(addr, c)| {
                let mut m = Map::new();
                m.insert("client".into(), addr.as_str().into());
                m.insert("queries".into(), Value::from(c.queries as i64));
                m.insert("long_names".into(), Value::from(c.long_names as i64));
                m.insert("parent_zones".into(), Value::from(c.zones.len() as i64));
                m.insert("parent_zones_capped".into(), Value::Bool(c.zones_capped));
                m.insert("txt".into(), Value::from(c.txt as i64));
                let matches: Map = ids
                    .iter()
                    .zip(c.matches.iter())
                    .filter(|(_, n)| **n > 0)
                    .map(|(id, n)| ((*id).to_owned(), Value::from(*n as i64)))
                    .collect();
                m.insert("list_matches".into(), Value::Object(matches));
                Value::Object(m)
            })
            .collect();
        let mut d = Map::new();
        d.insert("schema".into(), SCHEMA.into());
        d.insert("hour_start".into(), Value::from(self.hour_start));
        d.insert("long_name_threshold".into(), Value::from(self.threshold as i64));
        d.insert("lists".into(), Value::Array(ids.iter().map(|i| Value::from(*i)).collect()));
        d.insert("rows".into(), Value::from(self.rows as i64));
        d.insert("rows_refused".into(), Value::from(self.refused as i64));
        d.insert("rows_outside_hour".into(), Value::from(self.outside as i64));
        d.insert("rows_clients_dropped".into(), Value::from(self.dropped as i64));
        d.insert("clients".into(), Value::Array(items));
        Value::Object(d)
    }
}

/// Read the next line into `line`, without its newline, keeping at most [`MAX_INPUT_LINE`] + 1
/// bytes of it (the rest is read past). False at the end of the input.
fn next_line(input: &mut impl BufRead, line: &mut Vec<u8>) -> std::io::Result<bool> {
    line.clear();
    let mut any = false;
    loop {
        let buf = match input.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return Ok(any);
        }
        any = true;
        let end = buf.iter().position(|b| *b == b'\n');
        let piece = buf.get(..end.unwrap_or(buf.len())).unwrap_or_default();
        let room = (MAX_INPUT_LINE + 1).saturating_sub(line.len());
        line.extend_from_slice(piece.get(..room.min(piece.len())).unwrap_or_default());
        let used = piece.len() + usize::from(end.is_some());
        input.consume(used);
        if end.is_some() {
            return Ok(true);
        }
    }
}

const DOC_KEYS: [&str; 9] = [
    "schema",
    "hour_start",
    "long_name_threshold",
    "lists",
    "rows",
    "rows_refused",
    "rows_outside_hour",
    "rows_clients_dropped",
    "clients",
];
const CLIENT_KEYS: [&str; 7] = ["client", "queries", "long_names", "parent_zones", "parent_zones_capped", "txt", "list_matches"];

fn exact(m: &Map, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}

fn count(v: Option<&Value>) -> Option<i64> {
    spud_ingest::py::int_in(v, 0, i64::MAX)
}

/// The fetcher's check of a counters document: exactly the keys above, counts as non-negative
/// integers, canonical client addresses, list ids that are declared in `lists`, and nothing
/// else. Returns the document's hour.
pub fn check_document(v: &Value) -> Result<i64, &'static str> {
    const BAD: &str = "counters_document_invalid";
    let d = v.as_object().ok_or(BAD)?;
    if !exact(d, &DOC_KEYS) || d.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(BAD);
    }
    let hour = spud_ingest::py::int_in(d.get("hour_start"), 0, 4_102_444_800).filter(|h| h % 3600 == 0).ok_or(BAD)?;
    spud_ingest::py::int_in(d.get("long_name_threshold"), 20, 253).ok_or(BAD)?;
    for k in ["rows", "rows_refused", "rows_outside_hour", "rows_clients_dropped"] {
        count(d.get(k)).ok_or(BAD)?;
    }
    let lists = d.get("lists").and_then(Value::as_array).ok_or(BAD)?;
    if lists.len() > MAX_LISTS {
        return Err(BAD);
    }
    let mut ids: Vec<&str> = Vec::new();
    for l in lists {
        let id = l.as_str().filter(|s| is_list_id(s) && !ids.contains(s)).ok_or(BAD)?;
        ids.push(id);
    }
    let clients = d.get("clients").and_then(Value::as_array).ok_or(BAD)?;
    if clients.len() > MAX_CLIENTS {
        return Err(BAD);
    }
    let mut seen = HashSet::new();
    for c in clients {
        let c = c.as_object().ok_or(BAD)?;
        if !exact(c, &CLIENT_KEYS) {
            return Err(BAD);
        }
        let addr = c.get("client").and_then(Value::as_str).ok_or(BAD)?;
        if spud_ingest::netaddr::normalize_ip(addr).as_deref() != Some(addr) || !seen.insert(addr) {
            return Err(BAD);
        }
        for k in ["queries", "long_names", "parent_zones", "txt"] {
            count(c.get(k)).ok_or(BAD)?;
        }
        c.get("parent_zones_capped").and_then(Value::as_bool).ok_or(BAD)?;
        let matches = c.get("list_matches").and_then(Value::as_object).ok_or(BAD)?;
        for (id, n) in matches {
            if !ids.contains(&id.as_str()) || count(Some(n)).is_none_or(|n| n < 1) {
                return Err(BAD);
            }
        }
    }
    Ok(hour)
}

pub const CODES: &[&str] = &[
    "config_counters_out_of_range",
    "config_too_many_lists",
    "config_list_id_invalid",
    "list_file_unreadable",
    "list_file_invalid",
    "list_file_too_large",
    "hour_start_invalid",
    "input_read_failed",
    "counters_document_invalid",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> CountersConfig {
        CountersConfig::parse(br#"{"long_name_threshold":30,"lists":[{"id":"list-a","file":"/etc/x"}]}"#).unwrap()
    }

    #[test]
    fn parent_zones_are_the_last_two_labels() {
        assert_eq!(parent_zone("a.b.example.test"), "example.test");
        assert_eq!(parent_zone("example.test"), "example.test");
        assert_eq!(parent_zone("localhost"), "localhost");
        assert_eq!(normal_name("WWW.Example.Test.").as_deref(), Some("www.example.test"));
        assert_eq!(normal_name("."), None);
    }

    #[test]
    fn list_ids_cannot_carry_a_name() {
        assert!(is_list_id("list-a"));
        for bad in ["evil.example.test", "", "A", &"a".repeat(33), "a b"] {
            assert!(!is_list_id(bad), "{bad}");
        }
        assert!(CountersConfig::parse(br#"{"lists":[{"id":"x.example.test","file":"/etc/x"}]}"#).is_err());
    }

    #[test]
    fn rows_outside_the_hour_and_bad_rows_are_counted() {
        let mut c = Counter::new(1_767_225_600, &cfg(), Lists::default()).unwrap();
        let input = concat!(
            "[{\"timestamp\":\"2026-01-01 00:10:00\",\"client_ip\":\"192.0.2.10\",\"qname\":\"a.example.test\",\"qtype\":16},\n",
            "{\"timestamp\":\"2026-01-01 01:00:00\",\"client_ip\":\"192.0.2.10\",\"qname\":\"a.example.test\",\"qtype\":1},\n",
            "{\"timestamp\":\"2026-01-01 00:10:00\",\"client_ip\":\"not-an-address\",\"qname\":\"a.example.test\",\"qtype\":1},\n",
            "not json\n",
            "{\"timestamp\":\"2026-01-01 00:10:00\",\"client_ip\":\"192.0.2.10\",\"qname\":null,\"qtype\":null}]\n",
        );
        c.read_lines(input.as_bytes()).unwrap();
        let d = c.document();
        check_document(&d).unwrap();
        let m = d.as_object().unwrap();
        assert_eq!(m.get("rows"), Some(&Value::from(5)));
        assert_eq!(m.get("rows_refused"), Some(&Value::from(2)));
        assert_eq!(m.get("rows_outside_hour"), Some(&Value::from(1)));
        let client = m.get("clients").unwrap().as_array().unwrap().first().unwrap().as_object().unwrap();
        assert_eq!(client.get("queries"), Some(&Value::from(2)));
        assert_eq!(client.get("txt"), Some(&Value::from(1)));
        assert!(Counter::new(1_767_225_601, &cfg(), Lists::default()).is_err());
    }

    /// Wave 15E: one line without a newline is refused without being held in memory.
    #[test]
    fn wave15e_an_endless_line_is_refused_without_being_held() {
        use std::io::Read;
        let peak = || -> u64 {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
            line.split_whitespace().nth(1).unwrap().parse().unwrap()
        };
        let mut c = Counter::new(1_767_225_600, &cfg(), Lists::default()).unwrap();
        let row = b"\n{\"timestamp\":\"2026-01-01 00:10:00\",\"client_ip\":\"192.0.2.10\",\"qname\":null,\"qtype\":1}\n";
        let input = std::io::repeat(b'x').take(128 << 20).chain(row.as_slice());
        let before = peak();
        c.read_lines(std::io::BufReader::new(input)).unwrap();
        let grown = peak() - before;
        assert!(grown < 48 * 1024, "grew by {grown} KiB");
        assert_eq!((c.rows, c.refused, c.clients.len()), (2, 1, 1));
        // A line of exactly the limit is still read; one byte more is refused.
        for (len, refused) in [(MAX_INPUT_LINE, 1), (MAX_INPUT_LINE + 1, 2)] {
            let mut text = row.trim_ascii().to_vec();
            text.resize(len, b' ');
            c.read_lines(text.as_slice()).unwrap();
            assert_eq!(c.refused, refused);
        }
        assert_eq!(c.rows, 4);
    }
}
