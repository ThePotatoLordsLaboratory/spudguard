//! The native journal reader against journalctl, on generated journal files
//! (`tests/fixtures/journal`, made by `make_fixtures.py` with
//! `systemd-journal-remote`; synthetic records only). Every expectation is
//! journalctl's own output, recorded when the fixtures were made.

use spud_agent::{
    clock::{Clock, ManualClock},
    journal::{JournalGap, NativeItem, NativeJournalReader, ResumeMode},
    journal_decompress::Inflate,
    journal_files::FileSelection,
    journal_format::{BootSeek, Fault, JFile, Pager},
    journal_helper::{HelperConfig, Initial, normalize_line},
    journal_native::{Journal, JournalNative, Loc, parse_cursor},
};
use spud_proto::{Map, Value};
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

const MID: &str = "5eed0000000000000000000000000001";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/journal")
}

fn gunzip(p: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(p).unwrap()).read_to_end(&mut out).unwrap();
    out
}

fn json_lines(p: &Path) -> Vec<serde_json::Value> {
    String::from_utf8(gunzip(p)).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// A journal directory as journalctl finds it: `<root>/<machine-id>/` and the id file.
struct Tree {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    dir: PathBuf,
    sel: FileSelection,
}

fn tree() -> Tree {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("journal");
    let dir = root.join(MID);
    std::fs::create_dir_all(&dir).unwrap();
    let mid = tmp.path().join("machine-id");
    std::fs::write(&mid, format!("{MID}\n")).unwrap();
    let sel = FileSelection { roots: vec![root.clone()], machine_id: mid, rescan_ms: 1000 };
    Tree { _tmp: tmp, root, dir, sel }
}

fn place(t: &Tree, gz: &Path, name: &str) -> PathBuf {
    let p = t.dir.join(name);
    std::fs::write(&p, gunzip(gz)).unwrap();
    p
}

fn to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::Null => serde_json::Value::Null,
        Value::String(s) => serde_json::Value::String(s.clone()),
        Value::Array(a) => serde_json::Value::Array(a.iter().map(to_json).collect()),
        Value::Number(n) => serde_json::Value::from(n.as_u64().unwrap()),
        other => panic!("unexpected {other:?}"),
    }
}

fn doc_json(doc: &Map) -> serde_json::Value {
    serde_json::Value::Object(doc.iter().map(|(k, v)| (k.clone(), to_json(v))).collect())
}

/// Every record from the current location on, all fields.
fn drain(j: &mut Journal) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut doc = Map::new();
    while let Some(i) = j.peek().unwrap() {
        j.fields(i, None, &mut doc).unwrap();
        j.consume(i);
        out.push(doc_json(&doc));
        assert!(out.len() < 100_000);
    }
    out
}

fn cursors(j: &mut Journal) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(i) = j.peek().unwrap() {
        out.push(j.cursor(i).unwrap());
        j.consume(i);
    }
    out
}

#[test]
fn every_format_variant_reads_as_journalctl_prints_it() {
    let dir = fixtures().join("format");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().into_string().ok())
        .filter_map(|n| n.strip_suffix(".journal.gz").map(str::to_owned))
        .collect();
    names.sort();
    assert_eq!(names.len(), 14, "{names:?}");
    for name in names {
        let t = tree();
        place(&t, &dir.join(format!("{name}.journal.gz")), &format!("{name}.journal"));
        let want = json_lines(&dir.join(format!("{name}.json.gz")));
        let mut j = Journal::new(t.sel.clone(), false);
        j.rescan().unwrap();
        j.seek(Loc::Head);
        let got = drain(&mut j);
        assert_eq!(got.len(), want.len(), "{name}: record count");
        for (k, (g, w)) in got.iter().zip(&want).enumerate() {
            assert_eq!(g, w, "{name}: record {k}");
        }
        // The damaged files are skipped where journalctl skips, and counted.
        let counted: Vec<&str> = j.counters.iter().map(|(n, _)| *n).collect();
        match name.as_str() {
            "bad-data" => assert!(counted.contains(&"journal_native_bad_fields"), "{counted:?}"),
            "bad-entry" | "dirty-tail" => assert_eq!(got.len(), if name == "bad-entry" { 53 } else { 51 }),
            _ => assert!(counted.is_empty(), "{name}: {counted:?}"),
        }
    }
}

fn merge_tree() -> Tree {
    let t = tree();
    let src = fixtures().join("merge/root").join(MID);
    for e in std::fs::read_dir(&src).unwrap() {
        let n = e.unwrap().file_name().into_string().unwrap();
        place(&t, &src.join(&n), n.strip_suffix(".gz").unwrap());
    }
    t
}

#[test]
fn merged_files_and_every_start_point_match_journalctl() {
    let t = merge_tree();
    let head = json_lines(&fixtures().join("merge/head.json.gz"));
    let cases: serde_json::Value = serde_json::from_slice(&gunzip(&fixtures().join("merge/cases.json.gz"))).unwrap();
    let mut j = Journal::new(t.sel.clone(), false);
    j.rescan().unwrap();
    assert_eq!(j.files().len(), 6);
    j.seek(Loc::Head);
    let got = drain(&mut j);
    assert_eq!(got.len(), head.len());
    for (k, (g, w)) in got.iter().zip(&head).enumerate() {
        assert_eq!(g, w, "head record {k}");
    }
    let list = |v: &serde_json::Value| -> Vec<String> {
        v.as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect()
    };
    // `--after-cursor` (the follow start from a cursor file).
    for (c, want) in cases["after"].as_object().unwrap() {
        j.seek(Loc::Seek(parse_cursor(c).unwrap()));
        if let Some(i) = j.peek().unwrap()
            && j.cursor(i).as_deref() == Some(c.as_str())
        {
            j.consume(i);
        }
        assert_eq!(cursors(&mut j), list(want), "after {c}");
    }
    // `--cursor` (the continuity probe): the first record only.
    for (c, want) in cases["at"].as_object().unwrap() {
        j.seek(Loc::Seek(parse_cursor(c).unwrap()));
        let first = j.peek().unwrap().map(|i| j.cursor(i).unwrap());
        assert_eq!(first.into_iter().collect::<Vec<_>>(), list(want), "at {c}");
    }
    // `--since`.
    for (s, want) in cases["since"].as_object().unwrap() {
        let us = s.parse::<u64>().unwrap() * 1_000_000;
        j.seek(Loc::Seek(spud_agent::journal_native::Fields { realtime: Some(us), ..Default::default() }));
        assert_eq!(cursors(&mut j), list(want), "since {s}");
    }
}

#[test]
fn a_boot_is_found_through_its_data_object_in_keyed_and_jenkins_files() {
    let t = merge_tree();
    let boot1: [u8; 16] = core::array::from_fn(|i| u8::from_str_radix(&"5eed0000000000000000000000000b01"[2 * i..2 * i + 2], 16).unwrap());
    let mut pg = Pager::default();
    let mut z = Inflate::default();
    let mut seen = 0;
    // Each file gets its own serial, as the reader gives them: the shared page cache is keyed by it.
    for (serial, e) in (1u64..).zip(std::fs::read_dir(&t.dir).unwrap()) {
        let p = e.unwrap().path();
        let mut f = JFile::open(&p, serial).unwrap();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        let got = f.boot_seek(&mut pg, &mut z, boot1, 0).unwrap();
        if name.starts_with("system@5eed00000000000000000000000000b2") {
            // The older file (xz, Jenkins hash) holds boot 1 from its sixth entry.
            assert!(matches!(got, BootSeek::At(5, _)), "{name}: {got:?}");
            seen += 1;
        } else if name == "system.journal" || name == "user-1000.journal" {
            // These hold boot 1 too (siphash, keyed by their file id).
            assert!(matches!(got, BootSeek::At(..)), "{name}: {got:?}");
            seen += 1;
        }
        let none = f.boot_seek(&mut pg, &mut z, [9; 16], 0).unwrap();
        assert_eq!(none, BootSeek::NoBoot, "{name}");
    }
    assert_eq!(seen, 3);
}

fn reader_cfg(t: &Tree, initial: Initial) -> HelperConfig {
    let mut cfg = HelperConfig::production(t.root.parent().unwrap().join("cursors"));
    cfg.files = Some(t.sel.clone());
    cfg.initial = initial;
    cfg.classify_message = true;
    cfg.message_text = spud_agent::journal_helper::PROFILE_NAMES.to_vec();
    cfg
}

/// What the helper would hand out for journalctl's records `want`.
fn helper_items(want: &[serde_json::Value], cfg: &HelperConfig) -> Vec<(String, NativeItem)> {
    want.iter().map(|r| normalize_line(serde_json::to_string(r).unwrap().as_bytes(), cfg).unwrap()).collect()
}

/// Read to the end, committing each batch as the supervisor does.
fn deliver(r: &mut JournalNative, after: &mut Option<String>) -> Vec<NativeItem> {
    let mut out = Vec::new();
    for _ in 0..10_000 {
        let b = r.read_batch(after.as_deref(), 65536, 64).unwrap();
        assert!(b.gap.is_none(), "{:?}", b.gap);
        if b.items.is_empty() {
            return out;
        }
        out.extend(b.items);
        let last = match out.last().unwrap() {
            NativeItem::Event(x) | NativeItem::Skip(x) => spud_agent::journal::header(x).unwrap().0,
        };
        *after = Some(last);
    }
    panic!("no end");
}

#[test]
fn the_reader_delivers_what_the_helper_would_and_keeps_its_cursor_semantics() {
    let t = merge_tree();
    let head = json_lines(&fixtures().join("merge/head.json.gz"));
    // Five minutes after the fixture's records (the look-back is six hours).
    let clock = Arc::new(ManualClock::new(1_700_000_300_000));
    let cfg = reader_cfg(&t, Initial::Retained);
    let want = helper_items(&head, &cfg);
    assert!(want.iter().any(|(_, i)| matches!(i, NativeItem::Event(_))));
    // Everything retained.
    let mut r = JournalNative::new(cfg.clone(), "j", clock.clone()).unwrap();
    let mut after = None;
    let got = deliver(&mut r, &mut after);
    assert_eq!(got, want.iter().map(|(_, i)| i.clone()).collect::<Vec<_>>());
    // From a durable cursor: strictly after it, and the resume says so.
    for k in [0usize, 9, 40, 59, 60, 120, want.len() - 1] {
        let mut r = JournalNative::new(cfg.clone(), "j", clock.clone()).unwrap();
        let c = want[k].0.clone();
        let first = r.read_batch(Some(&c), 65536, 64).unwrap();
        assert_eq!(first.resume.map(|x| x.mode), Some(ResumeMode::Cursor), "{k}");
        let mut after = first.items.last().map(|i| match i {
            NativeItem::Event(x) | NativeItem::Skip(x) => spud_agent::journal::header(x).unwrap().0,
        });
        let mut got = first.items;
        if after.is_none() {
            after = Some(c.clone());
        }
        got.extend(deliver(&mut r, &mut after));
        assert_eq!(got, want[k + 1..].iter().map(|(_, i)| i.clone()).collect::<Vec<_>>(), "after {k}");
    }
    // A batch not committed is handed out again, unchanged.
    let mut r = JournalNative::new(cfg.clone(), "j", clock.clone()).unwrap();
    let a = r.read_batch(Some(&want[10].0), 65536, 8).unwrap();
    let b = r.read_batch(Some(&want[10].0), 65536, 8).unwrap();
    assert_eq!(a.items, b.items);
    assert!(b.counters.iter().any(|(n, _)| *n == "journal_batch_redelivered"));
    // A cursor whose entry is gone: a gap, then the stream from the overlap before its time.
    let gone = want[70].0.split(';').map(|p| if p.starts_with("x=") { "x=1234".to_owned() } else { p.to_owned() }).collect::<Vec<_>>().join(";");
    let mut r = JournalNative::new(cfg.clone(), "j", clock.clone()).unwrap();
    let g = r.read_batch(Some(&gone), 65536, 64).unwrap();
    assert_eq!(g.gap, Some(JournalGap::Vacuum));
    let resume = g.resume.unwrap();
    assert!(matches!(resume.mode, ResumeMode::SinceLastDelivered | ResumeMode::MaxLookback), "{resume:?}");
    let next = r.read_batch(Some(&gone), 65536, 64).unwrap();
    assert_eq!(next.resume, Some(resume));
    assert!(!next.items.is_empty());
    // An unknown sequence-number id with no entry at or after its time: missing.
    let mut r = JournalNative::new(cfg, "j", clock).unwrap();
    let late = "s=5eed00000000000000000000000000c3;i=5;b=5eed0000000000000000000000000b09;m=1;t=7fffffffffffff;x=1";
    assert_eq!(r.read_batch(Some(late), 65536, 64).unwrap().gap, Some(JournalGap::MissingCursor));
}

#[test]
fn following_reads_growth_and_rotation_once_each() {
    let t = tree();
    let fol = fixtures().join("follow");
    let active = place(&t, &fol.join("f-active.journal.gz"), "system.journal");
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let cfg = reader_cfg(&t, Initial::Retained);
    let want = helper_items(&json_lines(&fol.join("expected.json.gz")), &cfg);
    assert_eq!(want.len(), 50);
    let mut r = JournalNative::new(cfg.clone(), "j", clock.clone()).unwrap();
    let mut from_now = JournalNative::new(HelperConfig { initial: Initial::Now, ..cfg }, "n", clock.clone()).unwrap();
    let mut after = None;
    let mut now_after = None;
    let mut got = deliver(&mut r, &mut after);
    assert_eq!(got.len(), 20);
    assert!(deliver(&mut from_now, &mut now_after).is_empty(), "a start from now reads nothing old");
    // journald appends to the same file: write the grown file over it in place.
    {
        use std::os::unix::fs::FileExt;
        let f = std::fs::OpenOptions::new().write(true).open(&active).unwrap();
        f.write_all_at(&gunzip(&fol.join("f-grown.journal.gz")), 0).unwrap();
    }
    got.extend(deliver(&mut r, &mut after));
    assert_eq!(got.len(), 35);
    let new_only = deliver(&mut from_now, &mut now_after);
    assert_eq!(new_only, want[20..35].iter().map(|(_, i)| i.clone()).collect::<Vec<_>>());
    // Rotation: the active file becomes an archive (same inode), a new active file appears.
    let mut b = std::fs::read(&active).unwrap();
    b[16] = 2;
    std::fs::write(&active, &b).unwrap();
    std::fs::rename(&active, t.dir.join("system@5eed00000000000000000000000000a1-0000000000000001-00060a24182d8240.journal")).unwrap();
    place(&t, &fol.join("f-next.journal.gz"), "system.journal");
    // Nothing until the directories are listed again.
    clock.advance(1000);
    got.extend(deliver(&mut r, &mut after));
    assert_eq!(got, want.iter().map(|(_, i)| i.clone()).collect::<Vec<_>>());
    assert_eq!(deliver(&mut from_now, &mut now_after), want[35..].iter().map(|(_, i)| i.clone()).collect::<Vec<_>>());
    assert!(deliver(&mut r, &mut after).is_empty());
}

#[test]
fn an_unknown_incompatible_flag_falls_back_to_the_helper() {
    let t = tree();
    let p = place(&t, &fixtures().join("format/zstd-compact-keyed.journal.gz"), "system.journal");
    let mut b = std::fs::read(&p).unwrap();
    b[12] |= 0x20;
    std::fs::write(&p, &b).unwrap();
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_800_000_000_000));
    let mut cfg = reader_cfg(&t, Initial::Retained);
    // A helper that cannot start: the fallback is visible as its failure.
    cfg.journalctl = t.root.join("no-journalctl");
    let mut r = JournalNative::new(cfg.clone(), "j", Arc::clone(&clock)).unwrap();
    assert_eq!(r.read_batch(None, 65536, 64).unwrap_err().code(), "journal_native_unsupported");
    assert_eq!(r.unsupported, Some("journal_native_incompatible_flag"));
    let mut auto = spud_agent::journal_native::JournalAuto::new(cfg, "j", clock).unwrap();
    assert_eq!(auto.reader(), "native");
    assert_eq!(auto.read_batch(None, 65536, 64).unwrap_err().code(), "journal_helper_unavailable");
    assert_eq!(auto.reader(), "journalctl");
}

/// Journal files written by this test, for damage no fixture holds: the regular
/// format (64-bit array items, 16-byte entry items), no compression, Jenkins
/// hash, one entry array, and a data hash table so a boot can be found. Each test
/// then damages the bytes it needs to.
pub mod build {
    use spud_agent::journal_format::jenkins_hash64;

    pub const BOOT: [u8; 16] = [0x5e, 0xed, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b, 0x01];
    pub const SEQNUM_ID: [u8; 16] = [0x5e, 0xed, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0c, 0x01];
    pub const HEADER: usize = 272;
    const BUCKETS: usize = 64;

    pub struct Entry {
        pub seqnum: u64,
        pub realtime: u64,
        pub monotonic: u64,
        /// `NAME=value` payloads, in item order (a repeated payload is one data object).
        pub fields: Vec<Vec<u8>>,
    }

    impl Entry {
        /// A plain entry `k` (1-based) of `BOOT` with a short identifier and message.
        pub fn plain(k: u64) -> Self {
            Self {
                seqnum: k,
                realtime: 1_700_000_000_000_000 + k * 1_000_000,
                monotonic: 1_000_000 + k,
                fields: vec![
                    format!("_BOOT_ID={}", spud_agent::journal_format::hex(&BOOT)).into_bytes(),
                    b"SYSLOG_IDENTIFIER=test".to_vec(),
                    format!("MESSAGE=entry {k}").into_bytes(),
                ],
            }
        }
    }

    pub struct Built {
        pub bytes: Vec<u8>,
        /// Offset of each entry object.
        pub entries: Vec<u64>,
        /// Offset of the one entry-array object.
        pub array: u64,
        /// Offset of each distinct data object, by payload.
        pub data: Vec<(Vec<u8>, u64)>,
    }

    pub fn put64(b: &mut [u8], at: u64, v: u64) {
        b[at as usize..at as usize + 8].copy_from_slice(&v.to_le_bytes());
    }
    pub fn get64(b: &[u8], at: u64) -> u64 {
        u64::from_le_bytes(b[at as usize..at as usize + 8].try_into().unwrap())
    }

    fn object(b: &mut Vec<u8>, kind: u8, body: &[u8]) -> u64 {
        while !b.len().is_multiple_of(8) {
            b.push(0);
        }
        let at = b.len() as u64;
        b.push(kind);
        b.extend_from_slice(&[0u8; 7]);
        b.extend_from_slice(&(16 + body.len() as u64).to_le_bytes());
        b.extend_from_slice(body);
        at
    }

    /// Append a raw object of type `kind` (its body after the 16-byte object header)
    /// and fix the header's arena size and tail object; returns its offset.
    pub fn append(b: &mut Vec<u8>, kind: u8, body: &[u8]) -> u64 {
        let at = object(b, kind, body);
        while !b.len().is_multiple_of(8) {
            b.push(0);
        }
        let len = b.len() as u64;
        put64(b, 96, len - HEADER as u64);
        put64(b, 136, at);
        at
    }

    /// A file of `entries`; `cap` is the entry array's capacity (at least the entry count).
    pub fn file(entries: &[Entry], cap: usize, archived: bool) -> Built {
        let mut b = vec![0u8; HEADER];
        b[..8].copy_from_slice(b"LPKSHHRH");
        b[16] = if archived { 2 } else { 1 };
        b[24..40].copy_from_slice(&[0x5e, 0xed, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0f, 0x01]);
        b[40..56].copy_from_slice(&[0x5e, 0xed, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]);
        b[56..72].copy_from_slice(&BOOT);
        b[72..88].copy_from_slice(&SEQNUM_ID);
        put64(&mut b, 88, HEADER as u64);
        let table = object(&mut b, 2, &[0u8; BUCKETS * 16]) + 16;
        put64(&mut b, 104, table);
        put64(&mut b, 112, (BUCKETS * 16) as u64);
        let mut data: Vec<(Vec<u8>, u64)> = Vec::new();
        for e in entries {
            for f in &e.fields {
                if data.iter().any(|(p, _)| p == f) {
                    continue;
                }
                let hash = jenkins_hash64(f);
                let mut body = vec![0u8; 48];
                body[..8].copy_from_slice(&hash.to_le_bytes());
                body.extend_from_slice(f);
                let at = object(&mut b, 1, &body);
                // Link it at the end of its bucket's chain.
                let bucket = table + (hash % BUCKETS as u64) * 16;
                match get64(&b, bucket + 8) {
                    0 => put64(&mut b, bucket, at),
                    tail => put64(&mut b, tail + 24, at),
                }
                put64(&mut b, bucket + 8, at);
                data.push((f.clone(), at));
            }
        }
        let mut offs = Vec::new();
        for e in entries {
            let mut body = Vec::new();
            for v in [e.seqnum, e.realtime, e.monotonic] {
                body.extend_from_slice(&v.to_le_bytes());
            }
            body.extend_from_slice(&BOOT);
            let mut xor = 0u64;
            let mut items = Vec::new();
            for f in &e.fields {
                let at = data.iter().find(|(p, _)| p == f).unwrap().1;
                let hash = jenkins_hash64(f);
                xor ^= hash;
                items.extend_from_slice(&at.to_le_bytes());
                items.extend_from_slice(&hash.to_le_bytes());
            }
            body.extend_from_slice(&xor.to_le_bytes());
            body.extend_from_slice(&items);
            let at = object(&mut b, 3, &body);
            // Each data object names the first entry that uses it, and how many do.
            for f in &e.fields {
                let d = data.iter().find(|(p, _)| p == f).unwrap().1;
                if get64(&b, d + 40) == 0 {
                    put64(&mut b, d + 40, at);
                }
                let n = get64(&b, d + 56) + 1;
                put64(&mut b, d + 56, n);
            }
            offs.push(at);
        }
        let mut body = vec![0u8; 8];
        for k in 0..cap.max(entries.len()).max(1) {
            body.extend_from_slice(&offs.get(k).copied().unwrap_or(0).to_le_bytes());
        }
        let array = object(&mut b, 6, &body);
        while !b.len().is_multiple_of(8) {
            b.push(0);
        }
        let len = b.len() as u64;
        put64(&mut b, 96, len - HEADER as u64);
        put64(&mut b, 136, array);
        put64(&mut b, 152, entries.len() as u64);
        put64(&mut b, 176, array);
        if let (Some(f), Some(l)) = (entries.first(), entries.last()) {
            put64(&mut b, 168, f.seqnum);
            put64(&mut b, 160, l.seqnum);
            put64(&mut b, 184, f.realtime);
            put64(&mut b, 192, l.realtime);
            put64(&mut b, 200, l.monotonic);
        }
        Built { bytes: b, entries: offs, array, data }
    }
}

fn last_cursor(items: &[NativeItem]) -> Option<String> {
    items.last().map(|i| match i {
        NativeItem::Event(x) | NativeItem::Skip(x) => spud_agent::journal::header(x).unwrap().0,
    })
}

/// An entry any local account can send through journald's native socket: 300
/// distinct values of one wanted field (the identifier), each just under the
/// 4,096 bytes journalctl still prints, and each with a control byte, so that
/// journalctl prints it as an array of byte values.
fn hostile_entry(k: u64) -> build::Entry {
    let mut e = build::Entry::plain(k);
    e.fields.truncate(1);
    for n in 0..300u32 {
        let mut f = b"SYSLOG_IDENTIFIER=".to_vec();
        f.extend_from_slice(format!("{n:04}").as_bytes());
        f.extend(std::iter::repeat_n(1u8, 4096 - 18 - 4 - 1));
        e.fields.push(f);
    }
    e
}

/// A tree holding one active system file built from `entries`.
fn built_tree(entries: &[build::Entry]) -> (Tree, PathBuf) {
    let t = tree();
    let p = t.dir.join("system.journal");
    std::fs::write(&p, build::file(entries, entries.len(), false).bytes).unwrap();
    (t, p)
}

#[test]
fn an_entry_over_the_line_bound_is_one_counted_gap_and_is_never_read_again() {
    let (t, _) = built_tree(&[build::Entry::plain(1), hostile_entry(2), build::Entry::plain(3)]);
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let cfg = reader_cfg(&t, Initial::Retained);
    let mut r = JournalNative::new(cfg.clone(), "j", clock.clone()).unwrap();
    let first = r.read_batch(None, 65536, 64).unwrap();
    // The first entry, then the oversize entry as a skip, so the durable cursor moves past it.
    assert_eq!(first.gap, Some(JournalGap::Truncated));
    assert!(first.counters.contains(&("journal_oversize_lines", 1)), "{:?}", first.counters);
    assert_eq!(first.items.len(), 2, "{:?}", first.items);
    assert!(matches!(first.items[1], NativeItem::Skip(_)));
    let at_hostile = last_cursor(&first.items).unwrap();
    assert!(at_hostile.contains(";i=2;"), "{at_hostile}");
    // The same reader goes on after it.
    let next = r.read_batch(Some(&at_hostile), 65536, 64).unwrap();
    assert_eq!(next.gap, None);
    assert_eq!(next.items.len(), 1);
    assert!(last_cursor(&next.items).unwrap().contains(";i=3;"));
    // A restarted sensor resumes from the durable cursor: the entry is not read again.
    let mut again = JournalNative::new(cfg, "j", clock).unwrap();
    let b = again.read_batch(Some(&at_hostile), 65536, 64).unwrap();
    assert_eq!(b.gap, None);
    assert!(!b.counters.iter().any(|(n, _)| *n == "journal_oversize_lines"));
    assert_eq!(last_cursor(&b.items).unwrap(), last_cursor(&next.items).unwrap());
}

const PROBE_ENV: &str = "SPUD_JOURNAL_PEAK_PROBE";

fn status_bytes(key: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = s.lines().find(|l| l.starts_with(key)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() * 1024
}

/// Child side of the peak-memory test: read a warm-up tree (so code pages and
/// buffers are in), reset the process's peak resident size (`clear_refs` 5), read
/// the hostile tree, and print how far the peak rose above the size before it.
#[test]
fn oversize_entry_peak_probe() {
    let Ok(root) = std::env::var(PROBE_ENV) else { return };
    let root = PathBuf::from(root);
    let reader = |name: &str| {
        let sel = FileSelection {
            roots: vec![root.join(name).join("journal")],
            machine_id: root.join(name).join("machine-id"),
            rescan_ms: 1000,
        };
        let mut cfg = HelperConfig::production(root.join("cursors"));
        cfg.files = Some(sel);
        cfg.initial = Initial::Retained;
        cfg.classify_message = true;
        cfg.message_text = spud_agent::journal_helper::PROFILE_NAMES.to_vec();
        JournalNative::new(cfg, "j", Arc::new(ManualClock::new(1_800_000_000_000))).unwrap()
    };
    let mut warm = reader("warm");
    deliver(&mut warm, &mut None);
    drop(warm);
    let mut r = reader("hostile");
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let before = status_bytes("VmRSS:");
    let b = r.read_batch(None, 65536, 64).unwrap();
    let peak = status_bytes("VmHWM:");
    assert_eq!(b.gap, Some(JournalGap::Truncated));
    println!("PEAK_DELTA={}", peak.saturating_sub(before));
}

/// The hostile entry above would need about 40 MB as a field map. Measured in a
/// child process (its own peak resident size, reset just before the read), the
/// read that meets it stays under 1 MB above where it started.
#[test]
fn an_oversize_entry_is_refused_before_it_is_built() {
    let tmp = tempfile::tempdir().unwrap();
    for (name, entries) in [
        ("warm", vec![build::Entry::plain(1), build::Entry::plain(2), build::Entry::plain(3)]),
        ("hostile", vec![build::Entry::plain(1), hostile_entry(2), build::Entry::plain(3)]),
    ] {
        let dir = tmp.path().join(name).join("journal").join(MID);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(tmp.path().join(name).join("machine-id"), format!("{MID}\n")).unwrap();
        std::fs::write(dir.join("system.journal"), build::file(&entries, entries.len(), false).bytes).unwrap();
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["oversize_entry_peak_probe", "--exact", "--nocapture", "--test-threads=1"])
        .env(PROBE_ENV, tmp.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let delta: u64 = stdout
        .split("PEAK_DELTA=")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no probe result: {stdout} {}", String::from_utf8_lossy(&out.stderr)));
    assert!(delta < 1_000_000, "peak rose {delta} bytes");
}

const ARCHIVE: &str = "system@5eed00000000000000000000000000c1-0000000000000001-0006000000000001.journal";

fn plain(range: std::ops::RangeInclusive<u64>) -> Vec<build::Entry> {
    range.map(build::Entry::plain).collect()
}

/// Run `f` on another thread and fail if it takes longer than `secs`.
fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(secs)).expect("the reader did not finish in time")
}

#[test]
fn a_header_count_far_beyond_the_entry_list_sets_the_file_aside_and_the_rest_is_read() {
    let t = tree();
    let mut bad = build::file(&plain(1..=10), 10, true).bytes;
    build::put64(&mut bad, 152, 1 << 40);
    std::fs::write(t.dir.join(ARCHIVE), &bad).unwrap();
    std::fs::write(t.dir.join("system.journal"), build::file(&plain(11..=13), 3, false).bytes).unwrap();
    let sel = t.sel.clone();
    let (head, tail, counted) = within(30, move || {
        let mut j = Journal::new(sel, false);
        j.rescan().unwrap();
        j.seek(Loc::Head);
        let head = cursors(&mut j);
        j.seek_tail().unwrap();
        let tail = cursors(&mut j);
        (head, tail, j.counters.clone())
    });
    assert_eq!(head.len(), 3, "{head:?}");
    assert!(head[0].contains(";i=b;"), "{head:?}");
    assert!(tail.is_empty());
    assert!(counted.contains(&("journal_native_files_skipped", 1)), "{counted:?}");
    drop(t);
}

#[test]
fn a_header_count_beyond_the_entry_list_ends_reading_at_the_list_end() {
    // A count the arena could hold, but larger than the one entry array: reading and the
    // start from the newest entry both stop where the array ends.
    let t = tree();
    let mut b = build::file(&plain(1..=10), 10, true).bytes;
    build::append(&mut b, 7, &vec![0u8; 1000 * 88]);
    build::put64(&mut b, 152, 1000);
    std::fs::write(t.dir.join(ARCHIVE), &b).unwrap();
    let mut j = Journal::new(t.sel.clone(), false);
    j.rescan().unwrap();
    j.seek(Loc::Head);
    let all = cursors(&mut j);
    assert_eq!(all.len(), 10);
    let mut f = JFile::open(&t.dir.join(ARCHIVE), 1).unwrap();
    assert_eq!(f.chain_len().unwrap(), 10);
    let (i, m) = f.last_readable(&mut Pager::default()).unwrap().unwrap();
    assert_eq!((i, m.seqnum), (9, 10));
    assert_eq!(f.next_readable(&mut Pager::default(), 10).unwrap(), None);
    assert!(j.counters.is_empty(), "{:?}", j.counters);
}

#[test]
fn a_boot_entry_array_running_past_the_file_end_is_corrupt_not_a_panic() {
    let t = tree();
    let mut built = build::file(&plain(1..=3), 3, true);
    let b = &mut built.bytes;
    // A small entry array whose size field claims nearly all of the address space.
    let arr = build::append(b, 6, &[0u8; 16]);
    build::put64(b, arr + 8, u64::MAX - 7);
    let boot = built.data.iter().find(|(p, _)| p.starts_with(b"_BOOT_ID=")).unwrap().1;
    build::put64(b, boot + 48, arr);
    build::put64(b, boot + 56, u64::MAX >> 1);
    let p = t.dir.join(ARCHIVE);
    std::fs::write(&p, &*b).unwrap();
    let mut f = JFile::open(&p, 1).unwrap();
    let got = f.boot_seek(&mut Pager::default(), &mut Inflate::default(), build::BOOT, 1 << 54);
    assert_eq!(got, Err(Fault::Corrupt));
    // Through the reader: a cursor of another sequence-number id in that boot seeks by
    // monotonic time; the file is set aside and counted, and nothing panics.
    let mut j = Journal::new(t.sel.clone(), false);
    j.rescan().unwrap();
    let c = format!("s={};i=1;b={};m={:x};t=1;x=1", "ab".repeat(16), spud_agent::journal_format::hex(&build::BOOT), 1u64 << 54);
    j.seek(Loc::Seek(parse_cursor(&c).unwrap()));
    assert_eq!(j.peek().unwrap(), None);
    assert!(j.counters.contains(&("journal_native_files_broken", 1)), "{:?}", j.counters);
}

fn overwrite_at(p: &Path, at: u64, bytes: &[u8]) {
    use std::os::unix::fs::FileExt;
    std::fs::OpenOptions::new().write(true).open(p).unwrap().write_all_at(bytes, at).unwrap();
}

#[test]
fn a_live_file_seen_mid_growth_is_read_again_not_dropped() {
    let (t, p) = built_tree(&plain(1..=3));
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let cfg = reader_cfg(&t, Initial::Retained);
    let mut r = JournalNative::new(cfg, "j", clock.clone()).unwrap();
    let mut after = None;
    assert_eq!(deliver(&mut r, &mut after).len(), 3);
    // journald grows the file: the header names a larger arena before the file is
    // longer (as a refresh between the two steps sees it).
    let arena = build::get64(&std::fs::read(&p).unwrap(), 96);
    overwrite_at(&p, 96, &(arena + 8 * 1024 * 1024).to_le_bytes());
    let b = r.read_batch(after.as_deref(), 65536, 64).unwrap();
    assert!(b.items.is_empty() && b.gap.is_none() && b.fault.is_none(), "{b:?}");
    assert!(b.counters.contains(&("journal_native_files_retried", 1)), "{:?}", b.counters);
    assert!(!b.counters.iter().any(|(n, _)| *n == "journal_native_files_broken"));
    // The growth completes, with two more entries.
    std::fs::write(&p, build::file(&plain(1..=5), 5, false).bytes).unwrap();
    clock.advance(1000);
    let more = deliver(&mut r, &mut after);
    assert_eq!(more.len(), 2, "{more:?}");
    assert!(after.unwrap().contains(";i=5;"));
}

#[test]
fn a_live_file_that_stays_damaged_is_reported_set_aside_and_rechecked() {
    let (t, p) = built_tree(&plain(1..=3));
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let mut r = JournalNative::new(reader_cfg(&t, Initial::Retained), "j", clock.clone()).unwrap();
    let mut after = None;
    assert_eq!(deliver(&mut r, &mut after).len(), 3);
    overwrite_at(&p, 0, b"XXXXXXXX");
    let mut counted: Vec<(&str, u64)> = Vec::new();
    let mut fault = None;
    for _ in 0..12 {
        let b = r.read_batch(after.as_deref(), 65536, 64).unwrap();
        counted.extend(b.counters);
        fault = b.fault;
        if fault.is_some() {
            break;
        }
        clock.advance(spud_agent::journal_native::RETRY_MAX_MS);
    }
    assert_eq!(fault, Some("journal_native_live_set_aside"));
    let n = |name: &str| counted.iter().filter(|(c, _)| *c == name).map(|(_, v)| v).sum::<u64>();
    assert_eq!(n("journal_native_files_retried"), u64::from(spud_agent::journal_native::LIVE_RETRIES) + 1);
    assert_eq!((n("journal_native_live_set_aside"), n("journal_native_files_broken")), (1, 1));
    // Repaired: the next re-check reads it again and the source is no longer failing.
    std::fs::write(&p, build::file(&plain(1..=4), 4, false).bytes).unwrap();
    clock.advance(spud_agent::journal_native::RETRY_MAX_MS);
    let b = r.read_batch(after.as_deref(), 65536, 64).unwrap();
    assert_eq!(b.fault, None);
    assert_eq!(b.items.len(), 1);
}

/// Wait until a change of `path` gets a later change time than it has now. The kernel may
/// stamp files from a coarse clock (a tick of up to 10 ms), so two changes made one after the
/// other can carry the same time.
fn wait_for_a_later_ctime(path: &Path) {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;
    let ctime = |m: std::fs::Metadata| (m.ctime(), m.ctime_nsec());
    let now = ctime(std::fs::metadata(path).unwrap());
    let mut scratch = tempfile::tempfile().unwrap();
    let started = std::time::Instant::now();
    loop {
        scratch.write_all(b"x").unwrap();
        if ctime(scratch.metadata().unwrap()) > now {
            return;
        }
        assert!(started.elapsed() < std::time::Duration::from_millis(200), "the change time did not advance");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn a_source_with_no_readable_journal_file_fails_instead_of_reporting_ok() {
    let t = tree();
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    let mut r = JournalNative::new(reader_cfg(&t, Initial::Retained), "j", clock.clone()).unwrap();
    // Empty directories: nothing to read, and no "cursor missing" gap for a durable cursor.
    assert_eq!(r.read_batch(None, 65536, 64).unwrap_err().code(), "journal_native_no_files");
    let c = "s=5eed00000000000000000000000000c1;i=1;b=5eed0000000000000000000000000b01;m=1;t=1;x=1";
    clock.advance(120_000);
    assert_eq!(r.read_batch(Some(c), 65536, 64).unwrap_err().code(), "journal_native_no_files");
    // Files this account may not read: the same (unless the test runs with every permission).
    let p = t.dir.join("system.journal");
    std::fs::write(&p, build::file(&plain(1..=3), 3, false).bytes).unwrap();
    std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    if std::fs::File::open(&p).is_err() {
        clock.advance(120_000);
        assert_eq!(r.read_batch(None, 65536, 64).unwrap_err().code(), "journal_native_no_files");
    }
    // Readable again: the source reads. (It looks again at a file whose change time differs.)
    wait_for_a_later_ctime(&p);
    std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    clock.advance(120_000);
    let mut after = None;
    assert_eq!(deliver(&mut r, &mut after).len(), 3);
}

#[test]
fn unreadable_files_are_counted_once_and_forgotten_when_gone() {
    let t = tree();
    std::fs::write(t.dir.join("system.journal"), build::file(&plain(1..=3), 3, false).bytes).unwrap();
    let bad = t.dir.join("user-1000.journal");
    let mut j = Journal::new(t.sel.clone(), false);
    std::fs::write(&bad, b"not a journal file").unwrap();
    // A growing unreadable live file is one file, counted once.
    for k in 0..100 {
        overwrite_at(&bad, 18 + k, b"x");
        j.rescan().unwrap();
    }
    // Rotated or removed unreadable files are forgotten.
    for k in 0..100 {
        let gone = t.dir.join(format!("user-1000@5eed00000000000000000000000000c1-{k:016x}-0006000000000001.journal"));
        std::fs::write(&gone, b"not a journal file either").unwrap();
        j.rescan().unwrap();
        std::fs::remove_file(&gone).unwrap();
    }
    j.rescan().unwrap();
    let skipped: u64 = j.counters.iter().filter(|(n, _)| *n == "journal_native_files_skipped").map(|(_, v)| v).sum();
    assert_eq!(skipped, 101);
    assert_eq!(j.skipped_files(), 1);
}

#[test]
fn more_journal_files_than_the_native_bound_fall_back_to_journalctl() {
    let t = tree();
    let one = build::file(&plain(1..=1), 1, true).bytes;
    for k in 0..spud_agent::journal_native::MAX_NATIVE_FILES {
        std::fs::write(t.dir.join(format!("system@5eed00000000000000000000000000c1-{k:016x}-0006000000000001.journal")), &one)
            .unwrap();
    }
    let mut j = Journal::new(t.sel.clone(), false);
    j.rescan().unwrap();
    std::fs::write(t.dir.join("system.journal"), build::file(&plain(2..=2), 1, false).bytes).unwrap();
    assert_eq!(j.rescan(), Err(Fault::Unsupported("journal_native_too_many_files")));
}

mod arbitrary {
    use super::*;
    use proptest::prelude::*;

    fn read_all(bytes: &[u8]) {
        let t = tree();
        std::fs::write(t.dir.join("system.journal"), bytes).unwrap();
        let mut j = Journal::new(t.sel.clone(), false);
        if j.rescan().is_err() {
            return;
        }
        let mut doc = Map::new();
        for loc in [Loc::Head, Loc::Tail] {
            j.seek(loc);
            for _ in 0..500 {
                match j.peek() {
                    Ok(Some(i)) => {
                        let _ = j.fields(i, None, &mut doc);
                        j.consume(i);
                    }
                    _ => break,
                }
            }
        }
        let _ = j.seek_tail();
    }

    fn base(name: &str) -> Vec<u8> {
        gunzip(&fixtures().join(format!("format/{name}.journal.gz")))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn damaged_files_never_panic(
            which in 0usize..4,
            flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..40),
            cut in proptest::option::of(any::<usize>()),
        ) {
            let mut b = base(["zstd-compact-keyed", "xz-regular-keyed", "lz4-regular-jenkins", "no-compact-keyed"][which]);
            let n = b.len();
            for (at, v) in flips {
                // Most flips land in the objects; some in the header.
                let at = if at % 8 == 0 { at % 272 } else { at % n };
                b[at] ^= v | 1;
            }
            if let Some(c) = cut {
                b.truncate(c % n);
            }
            read_all(&b);
        }

        #[test]
        fn arbitrary_bytes_never_panic(tail in proptest::collection::vec(any::<u8>(), 0..20000)) {
            // A plausible header in front, so the objects are reached.
            let mut b = base("no-regular-keyed");
            b.truncate(272);
            b.extend_from_slice(&tail);
            read_all(&b);
        }
    }
}
