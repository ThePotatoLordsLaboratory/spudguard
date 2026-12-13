//! Replay a real audit log through the agent's own audit source and print only
//! numbers (and record-type names).
//!
//! ```text
//! audit_replay <coalesce_seconds> <audit log> [<older log> ...]
//! ```
//!
//! `coalesce_seconds` is 0 (off) or 60 to 3600. Logs are given oldest first
//! (for example `audit.log.2 audit.log.1 audit.log`). Each is opened read-only
//! and read once, line by line. The records are written, second by second of
//! their own time stamps, into a copy inside a private temporary directory
//! (mode 0700, under `TMPDIR`), which the agent's supervisor collects from as an
//! `audit_exec` source once per simulated second, exactly as in service mode,
//! with real state-database commits and no uplink. The clock follows the
//! records' time stamps (it never goes back; a quiet stretch is skipped after a
//! few seconds). Between two logs the copy is rotated the way the audit daemon
//! rotates its log, right where the two meet (renamed `.1`, the older `.1` to
//! `.2`, a new file started), without waiting for the agent to read the old file
//! to its end first: the agent reads the rest of the renamed file, then the new
//! one, and a group whose records are in both is one group. Every 10 simulated seconds the
//! spool is delivered and acknowledged through the agent's spool API (a stand-in
//! for a manager), and what was sent is counted. At the end the agent stops
//! cleanly (open windows are summarized). The temporary directory, with the copy
//! and the state, is then removed.
//!
//! The report is JSON on standard output. Its first member, `verdict`, says
//! plainly whether the run was clean and, if not, the first reason: every group
//! read is accounted for (sent in full or counted), no late component, no
//! incomplete group other than one orphan record at the very start of the first
//! file (a failed exec is complete), no rotation taken for a gap, nothing
//! delivered twice, nothing left unsent. It is about loss, repeats, incomplete
//! groups and gaps only: a kind of group that does not occur in the log is not a
//! fault. `countable_groups_seen` gives, for every countable set, how many groups
//! of it were read (sent in full or counted), zero included. `closed_by` counts the
//! groups by the rule that closed them (`proctitle`, `eoe`, `single`, `timeout`,
//! ...), whether they were then sent in full or counted; `rotation` the rotations,
//! how many the agent followed, the groups carried across one and the gaps.
//! `agent` has the collections, the collection slices, the records the agent read
//! (a record read twice counts twice), processor time (user and system) and peak
//! memory.
//!
//! The report holds counts, record-type names and
//! the names of the countable sets only: never a value from the log (no command,
//! account, address, path, unit or host name, no serial, no time stamp). A record
//! type that is not upper-case letters, digits and `_` is reported as `OTHER`;
//! past 64 distinct record-type sets the rest are summed under `OTHER`.
//!
//! Needs no root, no network and no agent configuration: only read access to the
//! logs and a writable `TMPDIR`. Nothing outside the temporary directory is
//! written. Errors are reported by a fixed code only.
#![forbid(unsafe_code)]
use serde_json::{Map, Value as J, json};
use spud_proto::Value;
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    io::{BufRead, BufReader, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const SOURCE: &str = "replay";
/// Distinct record-type sets reported by name.
const MAX_SETS: usize = 64;
/// Recently seen group keys and event ids remembered (for counting, bounded).
const RECENT: usize = 65_536;
/// Bytes of one simulated second held before they are written out.
const MAX_BUFFER: usize = 4 * 1024 * 1024;

/// Processor time of this process so far: (user, system) seconds.
fn cpu_times() -> (f64, f64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let rest = stat.rsplit(')').next().unwrap_or_default();
    let f: Vec<&str> = rest.split_whitespace().collect();
    let tick = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) as f64 / 100.0;
    (tick(11), tick(12))
}
fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// A record-type name as reported: the name when it has the documented shape.
fn type_name(t: &str) -> String {
    if !t.is_empty() && t.len() <= 32 && t.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
        t.to_owned()
    } else {
        "OTHER".to_owned()
    }
}

/// Insertion-ordered set of the last [`RECENT`] keys.
#[derive(Default)]
struct Recent {
    set: HashSet<u64>,
    order: VecDeque<u64>,
}
impl Recent {
    /// Whether `key` is new; remembers it.
    fn insert(&mut self, key: u64) -> bool {
        if !self.set.insert(key) {
            return false;
        }
        self.order.push_back(key);
        if self.order.len() > RECENT
            && let Some(old) = self.order.pop_front()
        {
            self.set.remove(&old);
        }
        true
    }
}
fn key(bytes: &[u8]) -> u64 {
    // Only to tell keys apart in memory; never printed.
    let d = spud_proto::digest::sha256_hex(bytes);
    u64::from_str_radix(d.as_str().get(..16).unwrap_or("0"), 16).unwrap_or(0)
}

/// Counts by record-type set, bounded.
#[derive(Default)]
struct BySet(BTreeMap<String, u64>);
impl BySet {
    fn add(&mut self, set: String, n: u64) {
        let k = if self.0.contains_key(&set) || self.0.len() < MAX_SETS { set } else { "OTHER".to_owned() };
        *self.0.entry(k).or_default() += n;
    }
    fn json(&self) -> J {
        J::Object(self.0.iter().map(|(k, v)| (k.clone(), json!(v))).collect())
    }
}

fn record_types(d: &Value) -> Vec<String> {
    match d.get("record_types") {
        Some(Value::Array(t)) => t.iter().filter_map(Value::as_str).map(type_name).collect(),
        _ => Vec::new(),
    }
}
fn set_of(types: &[String]) -> String {
    let mut t: Vec<&str> = types.iter().map(String::as_str).collect();
    t.sort_unstable();
    t.dedup();
    if t.is_empty() { "NONE".to_owned() } else { t.join("+") }
}

#[derive(Default)]
struct Sent {
    full: u64,
    full_by_set: BySet,
    full_by_countable: BTreeMap<&'static str, u64>,
    incomplete_by_set: BySet,
    incomplete_by_completion: BTreeMap<&'static str, u64>,
    by_completion: BTreeMap<&'static str, u64>,
    late: u64,
    summaries: u64,
    summaries_by_countable: BTreeMap<&'static str, u64>,
    summaries_by_set: BySet,
    repeats: u64,
    repeats_by_countable: BTreeMap<&'static str, u64>,
    other: u64,
    /// Full events whose serial was already shown by an earlier full event.
    split: u64,
    /// Events delivered a second time (same event id).
    sent_twice: u64,
    /// Incomplete events that are the orphan at the very start of the first file.
    orphan_at_start: u64,
    serials: Recent,
    ids: Recent,
}

/// Names the agent itself uses, mapped to these static strings (so the report
/// can only ever hold these).
fn known(name: Option<&str>, list: &[&'static str]) -> &'static str {
    name.and_then(|n| list.iter().copied().find(|k| *k == n)).unwrap_or("other")
}
const COMPLETIONS: [&str; 11] = [
    "proctitle",
    "eoe",
    "single",
    "orphan_proctitle",
    "orphan_eoe",
    "timeout",
    "capacity",
    "component_limit",
    "rotation_interrupted",
    "boot_ended",
    "late_component",
];
fn countable_names() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = spud_agent::audit_coalesce::COUNTABLE.iter().map(|c| c.name).collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn tally(d: &Value, id: &str, sent: &mut Sent) {
    if !sent.ids.insert(key(id.as_bytes())) {
        sent.sent_twice += 1;
    }
    let names = countable_names();
    if d.get("record").and_then(Value::as_str) == Some("coalesced_summary") {
        let n = d.get("repeat_count").and_then(Value::as_u64).unwrap_or(0);
        let set = known(d.get("coalesce_set").and_then(Value::as_str), &names);
        sent.summaries += 1;
        sent.repeats += n;
        *sent.summaries_by_countable.entry(set).or_default() += 1;
        *sent.repeats_by_countable.entry(set).or_default() += n;
        let types = d.get("identity").map(record_types).unwrap_or_default();
        sent.summaries_by_set.add(set_of(&types), 1);
        return;
    }
    sent.full += 1;
    let types = record_types(d);
    let set = set_of(&types);
    sent.full_by_set.add(set.clone(), 1);
    let completion = known(d.get("completion").and_then(Value::as_str), &COMPLETIONS);
    *sent.by_completion.entry(completion).or_default() += 1;
    if completion == "late_component" {
        sent.late += 1;
    } else if let Some(serial) = d.get("serial").and_then(Value::as_str)
        && !sent.serials.insert(key(serial.as_bytes()))
    {
        sent.split += 1;
    }
    if d.get("assembly_complete") != Some(&Value::Bool(true)) {
        sent.incomplete_by_set.add(set, 1);
        *sent.incomplete_by_completion.entry(completion).or_default() += 1;
        // The one incomplete event a clean run may have: the first file begins with
        // the last record of a group the agent never saw (an orphan at offset 0 of
        // the first epoch). Only that position is looked at, never a logged value.
        let at_start = d.get("start_offset").and_then(Value::as_u64) == Some(0)
            && d.get("epoch").and_then(Value::as_i64) == Some(0);
        if completion == "orphan_proctitle" && at_start {
            sent.orphan_at_start += 1;
        }
    }
    let countable = match d {
        Value::Object(m) => {
            let exec = spud_agent::audit_coalesce::exec_call(m);
            spud_agent::audit_coalesce::eligible(m, d.get("completion").and_then(Value::as_str).unwrap_or(""), exec)
                .map_or("none", |c| c.name)
        }
        _ => "none",
    };
    *sent.full_by_countable.entry(countable).or_default() += 1;
}

fn deliver(db: &spud_store::rusqlite::Connection, sent: &mut Sent) -> Result<(), &'static str> {
    let sink = spud_agent::spool::SpoolSink::new(
        db,
        spud_wire::ids::DeviceId::parse(&"01".repeat(32)).map_err(|_| "device")?,
        1,
        spud_proto::Sha256Hex::parse(&"02".repeat(32)).map_err(|_| "policy")?,
        Default::default(),
    )
    .map_err(|_| "spool_open")?;
    for _ in 0..100_000 {
        let Some(batch) = sink.offer(Default::default()).map_err(|_| "spool_offer")? else { return Ok(()) };
        for e in &batch.events {
            if e.record.source != "audit" {
                sent.other += 1;
                continue;
            }
            if let Some(d) = e.record.body.get("data") {
                tally(d, e.record.cursor.as_deref().unwrap_or(""), sent);
            }
        }
        let ack = spud_wire::msg::CommitAck {
            stream: batch.stream.clone(),
            epoch: 1,
            committed_through: batch.last_seq(),
            accepted: 0,
            duplicates: 0,
        };
        sink.acknowledge(&ack).map_err(|_| "spool_ack")?;
    }
    Ok(())
}

/// `(seconds, group key)` of a record line: from `msg=audit(SECS.MS:SERIAL):`.
fn stamp(line: &[u8]) -> Option<(u64, u64)> {
    let text = std::str::from_utf8(line.get(..line.len().min(256))?).ok()?;
    let (_, rest) = text.split_once("msg=audit(")?;
    let (inside, _) = rest.split_once(')')?;
    let (time, serial) = inside.split_once(':')?;
    let secs: u64 = time.split('.').next()?.parse().ok()?;
    serial.parse::<u64>().ok()?;
    Some((secs, key(inside.as_bytes())))
}
fn kind(line: &[u8]) -> String {
    let text = String::from_utf8_lossy(line.get(..line.len().min(64)).unwrap_or_default());
    type_name(text.strip_prefix("type=").and_then(|r| r.split(' ').next()).unwrap_or(""))
}

struct Run {
    dir: PathBuf,
    log: PathBuf,
    sup: Option<spud_agent::supervisor::Supervisor>,
    watch: Option<spud_store::Db>,
    cancel: spud_agent::supervisor::Cancellation,
    file: std::fs::File,
    buffer: Vec<u8>,
    now_s: Option<u64>,
    ticks: u64,
    /// Rotations of the copy.
    rotations: u64,
    /// Collection slices run, and records the agent read (a record read again counts again).
    slices: u64,
    records_read: u64,
    seconds: u32,
    sent: Sent,
    tracked_peak: i64,
}
impl Run {
    fn new_log(log: &Path) -> Result<std::fs::File, &'static str> {
        let f = std::fs::OpenOptions::new().create_new(true).append(true).open(log).map_err(|_| "copy_create")?;
        std::fs::set_permissions(log, std::fs::Permissions::from_mode(0o600)).map_err(|_| "copy_mode")?;
        Ok(f)
    }
    fn write_out(&mut self) -> Result<(), &'static str> {
        self.file.write_all(&self.buffer).map_err(|_| "copy_write")?;
        self.buffer.clear();
        Ok(())
    }
    fn open(&mut self, at_s: u64) -> Result<(), &'static str> {
        if self.sup.is_some() {
            return Ok(());
        }
        let state = self.dir.join("state");
        let config = format!(
            "state_dir={state:?}\ndevice='{}'\nepoch=1\npolicy_digest='{}'\n[[sources]]\nid='{SOURCE}'\nkind='audit_exec'\npath={:?}\nexpected_uid={}\nboot_id='replay'\ncoalesce_seconds={}\n",
            "01".repeat(32),
            "02".repeat(32),
            self.log,
            spud_store::fs::current_uid(),
            self.seconds
        );
        let cfg = self.dir.join("agent.toml");
        std::fs::write(&cfg, config).map_err(|_| "config_write")?;
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).map_err(|_| "config_mode")?;
        let config = spud_agent::supervisor::Config::parse(&cfg).map_err(|_| "config")?;
        spud_agent::collectors::check(&config).map_err(|_| "config_check")?;
        let now = i64::try_from(at_s.saturating_mul(1000)).map_err(|_| "time")?;
        self.sup = Some(spud_agent::collectors::open_supervisor(config, now).map_err(|e| {
            // The agent's own fixed error code, never a value from the log.
            eprintln!("audit_replay: the agent refused to start: {}", e.code());
            "supervisor_open"
        })?);
        self.watch = Some(spud_agent::state::open_state(&state, 0).map_err(|_| "state_open")?);
        Ok(())
    }
    /// One collection at the end of simulated second `s`.
    fn tick(&mut self, s: u64) -> Result<(), &'static str> {
        self.write_out()?;
        self.open(s)?;
        let now = i64::try_from(s.saturating_add(1).saturating_mul(1000)).map_err(|_| "time")?;
        if let Some(sup) = self.sup.as_mut() {
            let t = sup.tick(now, &self.cancel).map_err(|_| "tick")?;
            self.slices += t.slices as u64;
            self.records_read += t.records as u64;
        }
        self.ticks += 1;
        if self.ticks.is_multiple_of(10) {
            self.deliver()?;
        }
        self.now_s = Some(s);
        Ok(())
    }
    fn deliver(&mut self) -> Result<(), &'static str> {
        if let Some(w) = self.watch.as_ref() {
            let tracked: i64 = if spud_agent::audit_coalesce::present(w).map_err(|_| "state_read")? {
                w.query_row("SELECT count(*) FROM endpoint_audit_coalesce", [], |r| r.get(0)).map_err(|_| "state_read")?
            } else {
                0
            };
            self.tracked_peak = self.tracked_peak.max(tracked);
            deliver(w, &mut self.sent)?;
        }
        Ok(())
    }
    /// Collections, one simulated second apart, until the copy is read to its end
    /// and nothing is left assembling (at most `max`).
    fn settle(&mut self, max: u64) -> Result<(), &'static str> {
        let size = std::fs::metadata(&self.log).map_err(|_| "copy_stat")?.len();
        for _ in 0..max {
            let s = self.now_s.map_or(0, |s| s + 1);
            self.tick(s)?;
            let Some(w) = self.watch.as_ref() else { return Ok(()) };
            let offset: i64 = w
                .query_row("SELECT offset FROM tail_cursors WHERE collector_id=?1", [SOURCE], |r| r.get(0))
                .unwrap_or(0);
            let open: i64 = w
                .query_row("SELECT count(*) FROM endpoint_audit_exec WHERE source=?1", [SOURCE], |r| r.get(0))
                .unwrap_or(0);
            if u64::try_from(offset).unwrap_or(0) >= size && open == 0 {
                return Ok(());
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Input {
    files: u64,
    lines: u64,
    groups: u64,
    by_type: BTreeMap<String, u64>,
    no_stamp: u64,
    oversized: u64,
    unterminated: u64,
    clock_back: u64,
    skipped_quiet_s: u64,
}

fn run(seconds: u32, logs: &[PathBuf]) -> Result<(J, J), &'static str> {
    let tmp = tempfile::Builder::new().prefix("spud-replay-").tempdir().map_err(|_| "tmp")?;
    let d = tmp.path().to_path_buf();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).map_err(|_| "tmp_mode")?;
    for sub in ["state", "input"] {
        std::fs::create_dir(d.join(sub)).map_err(|_| "tmp_mkdir")?;
        std::fs::set_permissions(d.join(sub), std::fs::Permissions::from_mode(0o700)).map_err(|_| "tmp_mode")?;
    }
    let log = d.join("input").join("audit.log");
    let file = Run::new_log(&log)?;
    let mut r = Run {
        dir: d.clone(),
        log: log.clone(),
        sup: None,
        watch: None,
        cancel: Default::default(),
        file,
        buffer: Vec::new(),
        now_s: None,
        ticks: 0,
        rotations: 0,
        slices: 0,
        records_read: 0,
        seconds,
        sent: Sent::default(),
        tracked_peak: 0,
    };
    let mut input = Input::default();
    let mut groups = Recent::default();
    let cpu0 = cpu_times();
    let wall = std::time::Instant::now();
    for (i, path) in logs.iter().enumerate() {
        if i > 0 {
            // Rotate the copy as the audit daemon does, right where the given files
            // meet (often inside a group, and inside a second): what is buffered goes
            // to the old file, the older copies shift (`.1` to `.2`), the copy is
            // renamed `.1` and a new file is started. The agent reads the rest of the
            // renamed file first, then the new one, and joins a group whose records
            // are on both sides.
            r.write_out()?;
            let one = d.join("input").join("audit.log.1");
            let two = d.join("input").join("audit.log.2");
            let _ = std::fs::remove_file(&two);
            if one.exists() {
                std::fs::rename(&one, &two).map_err(|_| "copy_rotate")?;
            }
            std::fs::rename(&log, &one).map_err(|_| "copy_rotate")?;
            r.file = Run::new_log(&log)?;
            r.rotations += 1;
        }
        let f = std::fs::File::open(path).map_err(|_| "log_open")?;
        if !f.metadata().map_err(|_| "log_stat")?.is_file() {
            return Err("log_not_a_file");
        }
        input.files += 1;
        let mut reader = BufReader::with_capacity(1 << 16, f);
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = reader.read_until(b'\n', &mut line).map_err(|_| "log_read")?;
            if n == 0 {
                break;
            }
            if line.last() != Some(&b'\n') {
                input.unterminated += 1;
                line.push(b'\n');
            }
            if line.len() > spud_agent::tail::MAX_LINE {
                // The agent would stop at such a line; the replay leaves it out.
                input.oversized += 1;
                continue;
            }
            input.lines += 1;
            *input.by_type.entry(kind(&line)).or_default() += 1;
            match stamp(&line) {
                Some((secs, group)) => {
                    if groups.insert(group) {
                        input.groups += 1;
                    }
                    match r.now_s {
                        None => {
                            r.open(secs)?;
                            r.now_s = Some(secs);
                        }
                        Some(cur) if secs > cur => {
                            // The second `cur` is over: collect, then follow quiet seconds
                            // for a few collections (so groups can time out) and skip the rest.
                            r.tick(cur)?;
                            let quiet = secs - cur - 1;
                            for k in 1..=quiet.min(3) {
                                r.tick(cur + k)?;
                            }
                            input.skipped_quiet_s += quiet.saturating_sub(3);
                            r.now_s = Some(secs);
                        }
                        Some(cur) if secs < cur => input.clock_back += 1,
                        Some(_) => {}
                    }
                }
                None => input.no_stamp += 1,
            }
            r.buffer.extend_from_slice(&line);
            if r.buffer.len() >= MAX_BUFFER {
                r.write_out()?;
            }
        }
    }
    r.settle(600)?;
    r.deliver()?;
    let end = r.now_s.map_or(0, |s| s + 1);
    let stop = i64::try_from(end.saturating_add(1).saturating_mul(1000)).map_err(|_| "time")?;
    let stop_summaries = match r.sup.as_mut() {
        Some(s) => s.flush_coalesced(stop).map_err(|_| "stop")?,
        None => 0,
    };
    r.deliver()?;
    let cpu1 = cpu_times();
    let (user, system) = (cpu1.0 - cpu0.0, cpu1.1 - cpu0.1);
    let cpu = user + system;
    let wall = wall.elapsed().as_secs_f64();
    let watch = r.watch.as_ref();
    let counter = |name: &str| watch.and_then(|w| spud_agent::state::counter(w, name).ok()).unwrap_or(0);
    let left: i64 = watch.and_then(|w| w.query_row("SELECT count(*) FROM spool", [], |x| x.get(0)).ok()).unwrap_or(0);
    let (untracked, stats_summaries, stats_repeats) = watch
        .and_then(|w| spud_agent::audit_coalesce::health_rows(w).ok())
        .and_then(|rows| rows.into_iter().find(|row| row.0 == SOURCE))
        .map_or((0, 0, 0), |row| (row.2, row.3, row.4));
    let state_bytes: u64 = std::fs::read_dir(d.join("state"))
        .map(|it| it.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum())
        .unwrap_or(0);
    let s = &r.sent;
    let represented = (s.full - s.late - s.split) + s.repeats;
    let as_json = |m: &BTreeMap<&'static str, u64>| J::Object(m.iter().map(|(k, v)| ((*k).to_owned(), json!(v))).collect());
    let mut out = Map::new();
    out.insert("coalesce_seconds".into(), json!(seconds));
    out.insert(
        "input".into(),
        json!({
            "files": input.files,
            "records": input.lines,
            "groups": input.groups,
            "records_by_type": J::Object(input.by_type.iter().map(|(k, v)| (k.clone(), json!(v))).collect()),
            "records_without_time_stamp": input.no_stamp,
            "records_left_out_too_long": input.oversized,
            "last_line_without_newline": input.unterminated,
            "records_earlier_than_the_clock": input.clock_back,
            "quiet_seconds_skipped": input.skipped_quiet_s,
        }),
    );
    out.insert(
        "sent".into(),
        json!({
            "audit_events": s.full + s.summaries,
            "full": s.full,
            "full_by_record_types": s.full_by_set.json(),
            "full_by_countable_set": as_json(&s.full_by_countable),
            "full_by_completion": as_json(&s.by_completion),
            "summaries": s.summaries,
            "summaries_by_countable_set": as_json(&s.summaries_by_countable),
            "summaries_by_record_types": s.summaries_by_set.json(),
            "groups_counted_in_summaries": s.repeats,
            "groups_counted_by_countable_set": as_json(&s.repeats_by_countable),
            "other_events": s.other,
            "left_in_spool": left,
            "stop_summaries": stop_summaries,
        }),
    );
    // Every countable set, zero allowed: how many of its groups were read (sent in
    // full while eligible, or counted in a summary). Not part of the verdict.
    let seen: Map<String, J> = countable_names()
        .into_iter()
        .map(|set| {
            let n = s.full_by_countable.get(set).copied().unwrap_or(0) + s.repeats_by_countable.get(set).copied().unwrap_or(0);
            (set.to_owned(), json!(n))
        })
        .collect();
    out.insert("countable_groups_seen".into(), J::Object(seen));
    out.insert(
        "incomplete".into(),
        json!({
            "groups": s.incomplete_by_set.0.values().sum::<u64>(),
            "by_record_types": s.incomplete_by_set.json(),
            "by_completion": as_json(&s.incomplete_by_completion),
            "late_components": s.late,
        }),
    );
    let mut closed_by = Map::new();
    for reason in COMPLETIONS {
        closed_by.insert(reason.to_owned(), json!(counter(&format!("audit_exec_closed_{reason}"))));
    }
    closed_by.insert("eoe_after_its_proctitle".into(), json!(counter("audit_exec_eoe_after_proctitle")));
    out.insert("closed_by".into(), J::Object(closed_by));
    out.insert(
        "rotation".into(),
        json!({
            "rotations": r.rotations,
            "followed": counter("tail_rotations_followed"),
            "groups_carried_across": counter("audit_exec_carried_across_rotation"),
            "gaps": counter("gaps_tail"),
        }),
    );
    out.insert(
        "identities".into(),
        json!({ "tracked_peak": r.tracked_peak, "untracked": untracked, "summaries": stats_summaries, "repeats": stats_repeats }),
    );
    out.insert(
        "duplicates".into(),
        json!({
            "reread_groups_not_sent_again": counter("audit_exec_reread_suppressed"),
            "events_delivered_twice": s.sent_twice,
            "groups_counted_not_sent": s.repeats,
        }),
    );
    out.insert(
        "accounted".into(),
        json!({
            "every_group": if represented == input.groups { "yes" } else { "no" },
            "groups_read": input.groups,
            "groups_represented": represented,
            "full_events_for_a_group_already_shown": s.split,
            "late_components": s.late,
        }),
    );
    out.insert(
        "agent".into(),
        json!({
            "collections": r.ticks,
            "slices": r.slices,
            "records_read": r.records_read,
            "incomplete_counter": counter("audit_exec_incomplete"),
            "evicted_counter": counter("audit_exec_evicted"),
            "processor_seconds": (cpu * 100.0).round() / 100.0,
            "processor_seconds_user": (user * 100.0).round() / 100.0,
            "processor_seconds_system": (system * 100.0).round() / 100.0,
            "wall_seconds": (wall * 100.0).round() / 100.0,
            "peak_resident_kib": peak_rss_kib(),
            "state_bytes": state_bytes,
        }),
    );
    // The verdict: the first reason the run is not clean, in this order.
    let incomplete: u64 = s.incomplete_by_completion.values().sum();
    let reasons = [
        (represented != input.groups, "a group read is not accounted for exactly once"),
        (s.late > 0, "late components"),
        (incomplete > s.orphan_at_start || s.orphan_at_start > 1, "incomplete groups other than an orphan at the very start of the first file"),
        (counter("gaps_tail") > 0, "a rotation was not followed (a gap)"),
        (s.sent_twice > 0, "events delivered twice"),
        (left > 0, "events left unsent"),
    ];
    let first = reasons.iter().find(|(bad, _)| *bad).map(|(_, why)| *why);
    let verdict = json!({ "clean": if first.is_none() { "yes" } else { "no" }, "first_reason": first.unwrap_or("none") });
    drop(r);
    tmp.close().map_err(|_| "tmp_remove")?;
    Ok((verdict, J::Object(out)))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || {
        eprintln!("usage: audit_replay <coalesce_seconds: 0 or 60..3600> <audit log> [<newer log> ...] (oldest first)");
        std::process::exit(2);
    };
    let Some((first, rest)) = args.split_first() else { usage() };
    let Ok(seconds) = first.parse::<u32>() else { usage() };
    if rest.is_empty() || (seconds != 0 && !(60..=3600).contains(&seconds)) {
        usage();
    }
    let logs: Vec<PathBuf> = rest.iter().map(PathBuf::from).collect();
    match run(seconds, &logs) {
        Ok((verdict, report)) => {
            // The verdict first, on a line of its own (the other members follow in name order).
            let rest = serde_json::to_string_pretty(&report).unwrap_or_default();
            let body = rest.strip_prefix('{').unwrap_or(&rest);
            println!("{{\n  \"verdict\": {verdict},{body}");
        }
        Err(code) => {
            eprintln!("audit_replay: {code}");
            std::process::exit(1);
        }
    }
}
