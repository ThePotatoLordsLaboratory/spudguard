//! The native journal reader against journalctl on THIS machine's journal, read only.
//!
//! Two comparisons, record for record:
//! - `fields START [N]`: every field of every record, as `journalctl -o json`
//!   prints it (no `--output-fields`), against the native reader's field map.
//! - `items START [N]`: what the sensor's journal source delivers. The journalctl
//!   helper (production configuration with every message-text profile and the
//!   message classes, so the text paths run too) and the native reader, each
//!   driven through `read_batch` and committing each batch as the supervisor
//!   does, from the same durable cursor.
//!
//! START is `cursor:<journald cursor>` (strictly after it), `since:<unix seconds>`,
//! `head`, or `now` (records written after the start: the tool writes N lines with
//! `logger` and compares the first N new records). With `items`, `lost:<cursor>`
//! starts both from a cursor whose entry is gone (its `x=` changed): both must report
//! the same gap and then deliver the same records from the same time.
//!
//! How `items` drives the two readers:
//! - `since:<s>` starts both the way the sensor resumes after a lost cursor: from a
//!   cursor that names no entry and carries the time `s`, with no overlap and the
//!   longest look-back (30 days), so both report a gap and resume at `--since=@s`.
//!   (Before, `since:` fell through to "now" and compared nothing.)
//! - `head` runs each reader as one stream: the helper with no planned restarts (no
//!   lifetime, byte or memory recycling, no file selection, so one journalctl reads
//!   every file from the oldest record), as the native reader does. A helper restart
//!   resumes from a cursor, and over files with different sequence-number ids journald
//!   finds a cursor's place in each file again by time, which need not be the place a
//!   continuous read had reached; a run from the oldest record crosses such stretches
//!   (old boots, set-aside files, clock steps). The sensor never starts from the oldest
//!   record in the field (its first start is "now"; a lost cursor resumes at a time).
//! - A reader is taken to have ended after 30 s with no record (2 s for `now`), longer
//!   than a helper start's continuity probe (up to 15 s). Before, 2 s ended the helper
//!   side during one of its restarts.
//! - Each side prints its reader counters (restarts, windows, probes), and a
//!   difference says where the other reader has that record (earlier, later, or not
//!   among the records compared), never a value.
//!
//! With `fields`, a journalctl that prints neither `__SEQNUM` nor `__SEQNUM_ID` (systemd
//! before 254) is compared without those two fields, and the output says so once.
//!
//! Prints counts and the first difference (record index and field name, never a
//! value). Needs read access to the journal (root or the `systemd-journal`
//! group, or an ACL). Nothing is written but the helper's cursor file in a
//! temporary directory.
//!
//! Usage: `target/release/examples/journal_native_equal items cursor:'s=...' 100000`

use spud_agent::{
    clock::{Clock, SystemClock},
    journal::{NativeItem, NativeJournalReader},
    journal_files::FileSelection,
    journal_helper::{HelperConfig, Initial, JournalHelper, PROFILE_NAMES},
    journal_native::{Fields, Journal, JournalNative, Loc, parse_cursor},
};
use spud_proto::{Map, Value};
use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

fn to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::Null => serde_json::Value::Null,
        Value::String(s) => serde_json::Value::String(s.clone()),
        Value::Array(a) => serde_json::Value::Array(a.iter().map(to_json).collect()),
        Value::Number(n) => serde_json::Value::from(n.as_u64().unwrap()),
        other => panic!("unexpected {other:?}"),
    }
}

fn first_diff(a: &serde_json::Value, b: &serde_json::Value) -> String {
    let (Some(a), Some(b)) = (a.as_object(), b.as_object()) else { return "shape".into() };
    for k in a.keys().chain(b.keys()) {
        if a.get(k) != b.get(k) {
            return format!("field {k} (journalctl {}, native {})", a.contains_key(k), b.contains_key(k));
        }
    }
    "none".into()
}

/// journalctl older than systemd 254 prints neither `__SEQNUM` nor `__SEQNUM_ID`, which the
/// native reader always has. When journalctl's record has neither, both are left out of the
/// native side too (and the caller says so once); any other difference still counts.
/// Returns whether they were left out.
fn without_missing_seqnum(want: &serde_json::Value, got: &mut serde_json::Value) -> bool {
    let (Some(w), Some(g)) = (want.as_object(), got.as_object_mut()) else { return false };
    if w.contains_key("__SEQNUM") || w.contains_key("__SEQNUM_ID") {
        return false;
    }
    // Both removed (no short circuit).
    g.remove("__SEQNUM").is_some() | g.remove("__SEQNUM_ID").is_some()
}

fn logger(n: usize) {
    for i in 0..n {
        let _ = Command::new("logger").args(["-t", "spud-native-equal", &format!("equality line {i}")]).status();
    }
}

fn fields(start: &str, n: usize) {
    let mut args = vec!["-o".to_owned(), "json".into(), "--no-pager".into()];
    let mut j = Journal::new(FileSelection::production(), false);
    j.rescan().expect("journal files");
    match start.split_once(':') {
        Some(("cursor", c)) => {
            args.push(format!("--after-cursor={c}"));
            j.seek(Loc::Seek(parse_cursor(c).expect("cursor")));
            if let Some(i) = j.peek().unwrap()
                && j.cursor(i).as_deref() == Some(c)
            {
                j.consume(i);
            }
        }
        Some(("since", s)) => {
            args.push(format!("--since=@{s}"));
            let us = s.parse::<u64>().expect("seconds") * 1_000_000;
            j.seek(Loc::Seek(Fields { realtime: Some(us), ..Default::default() }));
        }
        _ if start == "now" => {
            args.extend(["--lines=0".into(), "--follow".into()]);
            j.seek_tail().unwrap();
        }
        _ => j.seek(Loc::Head),
    }
    let t = Instant::now();
    let mut child = Command::new("journalctl").args(&args).stdout(Stdio::piped()).spawn().expect("journalctl");
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    if start == "now" {
        std::thread::sleep(Duration::from_millis(500));
        logger(n);
    }
    let (mut same, mut native_n) = (0usize, 0usize);
    let mut doc = Map::new();
    let mut ended_native = false;
    let mut seqnum_note = false;
    for k in 0..n {
        let Some(Ok(line)) = lines.next() else { break };
        let want: serde_json::Value = serde_json::from_str(&line).unwrap();
        // Records written while this runs: journalctl follows them, so the native
        // reader reads its headers again (and lists the files) before it says "ended".
        let mut tries = 0;
        let got = loop {
            match j.peek().unwrap() {
                Some(i) => {
                    j.fields(i, None, &mut doc).unwrap();
                    j.consume(i);
                    break Some(serde_json::Value::Object(doc.iter().map(|(k, v)| (k.clone(), to_json(v))).collect()));
                }
                None if start == "now" || tries < 40 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(50));
                    j.refresh().unwrap();
                    j.rescan().unwrap();
                }
                None => break None,
            }
        };
        let Some(mut got) = got else {
            ended_native = true;
            println!("native ended at record {k}; journalctl has more");
            break;
        };
        native_n += 1;
        if without_missing_seqnum(&want, &mut got) && !seqnum_note {
            seqnum_note = true;
            println!("journalctl prints no __SEQNUM/__SEQNUM_ID (systemd before 254): both left out of the comparison");
        }
        if got == want {
            same += 1;
        } else {
            println!("DIFFERENT at record {k}: {}", first_diff(&want, &got));
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    println!(
        "fields {start}: {same} of {native_n} records identical (all fields){}; {:?}",
        if ended_native { ", then the native reader found no more" } else { "" },
        t.elapsed()
    );
}

fn header(i: &NativeItem) -> String {
    match i {
        NativeItem::Event(b) | NativeItem::Skip(b) => spud_agent::journal::header(b).unwrap().0,
    }
}

/// What one reader delivered: records, gaps, and its counters summed.
struct Run {
    items: Vec<NativeItem>,
    gaps: Vec<String>,
    counters: std::collections::BTreeMap<&'static str, u64>,
}

/// Read from `after` until `n` records or nothing more for `quiet`; commit each batch.
fn run(r: &mut dyn NativeJournalReader, mut after: Option<String>, n: usize, until: Instant, quiet: Duration) -> Run {
    let mut out = Vec::new();
    let mut gaps = Vec::new();
    let mut counters = std::collections::BTreeMap::new();
    let mut idle = Instant::now();
    while out.len() < n && Instant::now() < until {
        let b = match r.read_batch(after.as_deref(), 65536, 64) {
            Ok(b) => b,
            Err(e) => {
                gaps.push(format!("error {}", e.code()));
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        for (name, k) in &b.counters {
            *counters.entry(*name).or_insert(0) += k;
        }
        if let Some(g) = b.gap {
            gaps.push(format!("{} resume {:?}", g.code(), b.resume.map(|r| r.to_ref())));
        }
        if b.items.is_empty() {
            if idle.elapsed() > quiet {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        idle = Instant::now();
        after = Some(header(b.items.last().unwrap()));
        out.extend(b.items);
    }
    out.truncate(n);
    Run { items: out, gaps, counters }
}

/// A cursor that names no entry and carries the time `s` (seconds): a start there is a
/// lost cursor whose last record was at `s`.
fn cursor_at(s: u64) -> String {
    format!("s={0};i=1;b={0};m=0;t={1:x};x=0", "0".repeat(32), s.saturating_mul(1_000_000))
}

/// Where the record at `k` of `a` is in `b` (near `k`), without printing it.
fn whereabouts(a: &[NativeItem], b: &[NativeItem], k: usize) -> String {
    let want = header(&a[k]);
    let lo = k.saturating_sub(10_000);
    let hi = (k + 10_000).min(b.len());
    match b[lo..hi].iter().position(|i| header(i) == want) {
        Some(p) if lo + p < k => format!("{} records earlier", k - (lo + p)),
        Some(p) => format!("{} records later", lo + p - k),
        None => format!("not within 10000 records of index {k}"),
    }
}

fn items(start: &str, n: usize) {
    let tmp = std::env::temp_dir().join(format!("spud-native-equal-{}", std::process::id()));
    let mut cfg = HelperConfig::production(tmp.join("cursors"));
    cfg.classify_message = true;
    cfg.message_text = PROFILE_NAMES.to_vec();
    // The live rate limit would make both wait; it is the same code in both readers.
    cfg.live_records_per_sec = 1000;
    cfg.live_burst = 1000;
    let after = match start.split_once(':') {
        Some(("cursor", c)) => Some(c.to_owned()),
        Some(("since", s)) => {
            let s: u64 = s.parse().expect("seconds");
            cfg.catch_up_overlap_ms = 0;
            cfg.max_lookback_ms = 30 * 24 * 60 * 60 * 1000;
            let now = SystemClock::default().now_ms() / 1000;
            if (now as u64).saturating_sub(s) * 1000 > cfg.max_lookback_ms as u64 {
                println!("since {s} is more than 30 days ago: both readers start 30 days ago");
            }
            Some(cursor_at(s))
        }
        Some(("lost", c)) => Some(c.split(';').map(|p| if p.starts_with("x=") { "x=1".to_owned() } else { p.to_owned() }).collect::<Vec<_>>().join(";")),
        _ if start == "head" => {
            cfg.initial = Initial::Retained;
            // One journalctl from the oldest record, as the native reader reads.
            cfg.recycle_bytes = u64::MAX;
            cfg.recycle_ms = i64::MAX;
            cfg.recycle_rss_bytes = 0;
            cfg.recycle_combined_bytes = 0;
            cfg.files = None;
            println!("head: the helper runs as one journalctl with no planned restarts");
            None
        }
        _ => None,
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::default());
    let mut helper = JournalHelper::new(cfg.clone(), "equal", Arc::clone(&clock)).unwrap();
    let mut native = JournalNative::new(cfg, "equal", clock).unwrap();
    let until = Instant::now() + Duration::from_secs(if start == "now" { 30 } else { 3600 });
    let quiet = Duration::from_secs(if start == "now" { 2 } else { 30 });
    let (ra, rb, ta, tb);
    if start == "now" {
        // Both start first, then the lines are written.
        let _ = helper.read_batch(None, 65536, 64);
        let _ = native.read_batch(None, 65536, 64);
        logger(n);
        let t = Instant::now();
        ra = run(&mut helper, None, n, until, quiet);
        ta = t.elapsed();
        let t = Instant::now();
        rb = run(&mut native, None, n, until, quiet);
        tb = t.elapsed();
    } else {
        let t = Instant::now();
        ra = run(&mut helper, after.clone(), n, until, quiet);
        ta = t.elapsed();
        let t = Instant::now();
        rb = run(&mut native, after, n, until, quiet);
        tb = t.elapsed();
    }
    let (a, b, ga, gb) = (&ra.items, &rb.items, &ra.gaps, &rb.gaps);
    let common = a.len().min(b.len());
    let same = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
    let events = a.iter().filter(|i| matches!(i, NativeItem::Event(_))).count();
    println!("items {start}: helper {} records ({events} events) in {ta:?}, native {} in {tb:?}", a.len(), b.len());
    println!("  gaps helper {ga:?}, native {gb:?}");
    println!("  counters helper {:?}", ra.counters);
    println!("  counters native {:?}", rb.counters);
    println!("  identical prefix {same} of {common}");
    if same < common {
        let w = match (&a[same], &b[same]) {
            (NativeItem::Event(_), NativeItem::Skip(_)) | (NativeItem::Skip(_), NativeItem::Event(_)) => "event/skip",
            _ if header(&a[same]) != header(&b[same]) => "cursor",
            _ => "normalized fields",
        };
        println!("  DIFFERENT at {same}: {w}");
        if w == "cursor" {
            println!("  the helper's record is {} in the native list", whereabouts(a, b, same));
            println!("  the native record is {} in the helper's list", whereabouts(b, a, same));
        }
    }
    let _ = std::fs::remove_dir_all(tmp);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let n = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(usize::MAX);
    match (args.first().map(String::as_str), args.get(1)) {
        (Some("fields"), Some(s)) => fields(s, n),
        (Some("items"), Some(s)) => items(s, n),
        _ => {
            eprintln!("usage: journal_native_equal fields|items cursor:<c>|since:<s>|head|now|lost:<c> [N]");
            std::process::exit(2);
        }
    }
}
