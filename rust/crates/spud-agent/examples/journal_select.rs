//! Which journal files the journal helper would name to journalctl, read only.
//!
//! Reads this machine's journal directories as the sensor does
//! (`FileSelection::production()`): each file's 272-byte header and, for a file
//! journald did not close as an archive, its entry array tail, all with `pread`.
//! Nothing is written and journalctl is not run. Prints one line per candidate
//! (kept or left out, header state, header tail, last readable entry), the
//! window, and the time the selection took.
//!
//! Usage: `cargo run --release -p spud-agent --example journal_select -- CURSOR`
//! (a journald cursor), `-- --since SECONDS` or `-- --now`. Needs read access to
//! the journal (root or the `systemd-journal` group).

use std::{fs::File, io::Read, time::Instant};

use spud_agent::journal_files::{FileSelection, Start, cursor_seqnum, last_entry, parse_header, select};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let since;
    let start = match args.first().map(String::as_str) {
        Some("--now") => Start::Now,
        Some("--since") => {
            since = args.get(1).and_then(|s| s.parse::<i64>().ok()).expect("--since SECONDS");
            Start::Since(since)
        }
        Some(c) => Start::Cursor(c),
        None => {
            eprintln!("usage: journal_select CURSOR | --since SECONDS | --now");
            std::process::exit(2);
        }
    };
    if let Start::Cursor(c) = start {
        println!("cursor seqnum: {:?}", cursor_seqnum(c).map(|(_, n)| n));
    }
    let sel = FileSelection::production();
    let t = Instant::now();
    let got = select(&sel, start);
    let took = t.elapsed();
    let Some(got) = got else {
        println!("no selection: journalctl would scan every file itself ({took:?})");
        return;
    };
    let mid = std::fs::read_to_string(&sel.machine_id).unwrap_or_default();
    let mut all = Vec::new();
    for root in &sel.roots {
        for dir in [root.clone(), root.join(mid.trim())] {
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().into_owned();
                    if n.ends_with(".journal") || n.ends_with(".journal~") {
                        all.push(e.path());
                    }
                }
            }
        }
    }
    all.sort();
    for p in &all {
        let kept = got.files.contains(p);
        let mut line = format!("{} {}", if kept { "KEEP" } else { "out " }, p.file_name().unwrap().to_string_lossy());
        if let Ok(mut f) = File::open(p) {
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            let mut b = [0u8; 272];
            if f.read_exact(&mut b).is_ok()
                && let Some(h) = parse_header(&b, len)
            {
                line += &format!(
                    "  state {} n {} head {} tail {}",
                    h.state, h.n_entries, h.head_entry_seqnum, h.tail_entry_seqnum
                );
                if h.state != 2 || p.to_string_lossy().ends_with('~') {
                    let t = Instant::now();
                    let last = last_entry(&f, len, &h);
                    line += &format!("  last readable {:?} ({:?})", last.map(|l| l.0), t.elapsed());
                }
            }
        }
        println!("{line}");
    }
    println!("candidates {} named {} ({took:?} for the whole selection)", got.candidates, got.files.len());
    match got.window {
        Some(w) => println!(
            "window: {} files up to seqnum {}: {:?}",
            w.files.len(),
            w.last,
            w.files.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect::<Vec<_>>()
        ),
        None => println!("window: none"),
    }
}
