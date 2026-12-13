//! The follower finishes a replaced file before the new one, records every skipped byte
//! range as a gap, and never moves its position before the caller advances it.
use spudd::follow::{
    Batch, FollowStore, Follower, Gap, GapReason, MAX_BATCH_LINES, MAX_GAP_ROWS, MAX_LINE_BYTES, Start,
};
use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path};

/// State is only accepted in a directory nobody else can read.
fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn append(path: &Path, text: &[u8]) {
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    file.write_all(text).unwrap();
    file.sync_all().unwrap();
}
fn texts(batch: &Batch) -> Vec<String> {
    batch.lines.iter().map(|line| String::from_utf8(line.clone()).unwrap()).collect()
}
fn start(path: &Path) -> Follower {
    let (follower, gaps) = Follower::open(path, None, Start::Beginning).unwrap();
    assert!(gaps.is_empty());
    follower
}
/// Poll and advance once, returning the lines and gaps.
fn step(follower: &mut Follower) -> (Vec<String>, Vec<Gap>) {
    let batch = follower.poll().unwrap();
    let out = (texts(&batch), batch.gaps.clone());
    follower.advance(batch).unwrap();
    out
}
fn reasons(gaps: &[Gap]) -> Vec<GapReason> {
    gaps.iter().map(|gap| gap.reason).collect()
}

#[test]
fn returns_complete_lines_and_waits_for_an_unfinished_one() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    append(&path, b"a\nb\n\npar");
    let mut follower = start(&path);
    assert_eq!(step(&mut follower).0, ["a", "b"]);
    let idle = follower.poll().unwrap();
    assert!(idle.is_idle());
    follower.advance(idle).unwrap();
    append(&path, b"tial\n");
    assert_eq!(step(&mut follower).0, ["partial"]);
}

#[test]
fn position_moves_only_on_advance_and_a_stale_batch_is_refused() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    append(&path, b"a\n");
    let mut follower = start(&path);
    let first = follower.poll().unwrap();
    let again = follower.poll().unwrap();
    assert_eq!(texts(&first), ["a"]);
    assert_eq!(texts(&again), ["a"]);
    assert_eq!(follower.position().offset, 0);
    assert_eq!(follower.advance(again).unwrap().offset, 2);
    append(&path, b"b\n");
    let newer = follower.poll().unwrap();
    follower.advance(newer).unwrap();
    assert_eq!(follower.advance(first).unwrap_err().code(), "follow_stale_batch");
    assert_eq!(follower.position().offset, 4);
}

#[test]
fn a_replaced_file_is_finished_before_the_new_one_even_after_it_is_deleted() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    append(&path, b"1\n2\n");
    let mut follower = start(&path);
    assert_eq!(step(&mut follower).0, ["1", "2"]);
    let old = follower.position();
    // The reader is behind when the writer rotates, and the old file is then removed.
    append(&path, b"3\n4\n");
    let rotated = dir.path().join("alerts-old.json");
    fs::rename(&path, &rotated).unwrap();
    fs::remove_file(&rotated).unwrap();
    append(&path, b"5\n");
    let mut seen = Vec::new();
    let mut gaps = Vec::new();
    for _ in 0..6 {
        let (lines, found) = step(&mut follower);
        seen.extend(lines);
        gaps.extend(found);
    }
    assert_eq!(seen, ["3", "4", "5"]);
    assert!(gaps.is_empty());
    assert_ne!(follower.position().ino, old.ino);
    assert_eq!(follower.position().offset, 2);
}

#[test]
fn late_writes_to_the_old_file_restart_the_quiet_wait() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    append(&path, b"1\n");
    let mut follower = start(&path);
    assert_eq!(step(&mut follower).0, ["1"]);
    let rotated = dir.path().join("alerts-old.json");
    fs::rename(&path, &rotated).unwrap();
    append(&path, b"new\n");
    assert!(step(&mut follower).0.is_empty()); // first quiet poll
    append(&rotated, b"late\n"); // the writer had not let go yet
    assert_eq!(step(&mut follower).0, ["late"]);
    let mut seen = Vec::new();
    for _ in 0..4 {
        seen.extend(step(&mut follower).0);
    }
    assert_eq!(seen, ["new"]);
}

#[test]
fn an_unfinished_line_in_a_replaced_file_is_a_measured_gap() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    append(&path, b"1\nhalf");
    let mut follower = start(&path);
    assert_eq!(step(&mut follower).0, ["1"]);
    fs::rename(&path, dir.path().join("alerts-old.json")).unwrap();
    append(&path, b"2\n");
    let mut seen = Vec::new();
    let mut gaps = Vec::new();
    for _ in 0..4 {
        let (lines, found) = step(&mut follower);
        seen.extend(lines);
        gaps.extend(found);
    }
    assert_eq!(seen, ["2"]);
    assert_eq!(reasons(&gaps), [GapReason::UnfinishedLineAtRotation]);
    assert_eq!((gaps[0].offset, gaps[0].lost_bytes), (2, Some(4)));
}

#[test]
fn the_old_file_is_kept_while_the_path_is_missing() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    append(&path, b"1\n");
    let mut follower = start(&path);
    assert_eq!(step(&mut follower).0, ["1"]);
    let rotated = dir.path().join("alerts-old.json");
    fs::rename(&path, &rotated).unwrap();
    for _ in 0..4 {
        assert!(step(&mut follower).0.is_empty());
    }
    append(&rotated, b"2\n");
    assert_eq!(step(&mut follower).0, ["2"]);
}

#[test]
fn truncation_and_rewriting_in_place_are_gaps_and_reading_restarts() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    append(&path, b"1\n2\n");
    let mut follower = start(&path);
    assert_eq!(step(&mut follower).0, ["1", "2"]);
    fs::OpenOptions::new().write(true).truncate(true).open(&path).unwrap().write_all(b"3\n").unwrap();
    let (lines, gaps) = step(&mut follower);
    assert_eq!(lines, ["3"]);
    assert_eq!(reasons(&gaps), [GapReason::Truncated]);
    assert_eq!(gaps[0].offset, 4);
    // Same file, same length or longer, different earlier bytes.
    fs::OpenOptions::new().write(true).open(&path).unwrap().write_all(b"x\ny\nz\n").unwrap();
    let (lines, gaps) = step(&mut follower);
    assert_eq!(lines, ["x", "y", "z"]);
    assert_eq!(reasons(&gaps), [GapReason::Rewritten]);
}

#[test]
fn over_long_lines_are_counted_and_the_next_line_is_still_read() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    let mut data = vec![b'x'; MAX_LINE_BYTES + 1];
    data.extend_from_slice(b"\nok\n");
    append(&path, &data);
    let mut follower = start(&path);
    let batch = follower.poll().unwrap();
    assert_eq!((texts(&batch), batch.oversize_lines), (vec!["ok".to_owned()], 1));
    follower.advance(batch).unwrap();
    // Longer than one whole read: skipped across polls and counted once.
    let mut data = vec![b'y'; 5 * 1024 * 1024];
    data.extend_from_slice(b"\nafter\n");
    append(&path, &data);
    let (mut seen, mut oversize) = (Vec::new(), 0);
    for _ in 0..4 {
        let batch = follower.poll().unwrap();
        seen.extend(texts(&batch));
        oversize += batch.oversize_lines;
        follower.advance(batch).unwrap();
    }
    assert_eq!((seen, oversize), (vec!["after".to_owned()], 1));
    assert!(!follower.position().discarding);
}

#[test]
fn a_poll_returns_at_most_one_batch_of_lines() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    let data: String = (0..MAX_BATCH_LINES + 500).map(|n| format!("{n}\n")).collect();
    append(&path, data.as_bytes());
    let mut follower = start(&path);
    let first = step(&mut follower).0;
    let second = step(&mut follower).0;
    assert_eq!((first.len(), second.len()), (MAX_BATCH_LINES, 500));
    assert_eq!(second.last().map(String::as_str), Some("1499"));
}

#[test]
fn starting_at_the_end_skips_existing_lines_but_not_an_unfinished_one() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    append(&path, b"a\nb\npart");
    let (mut follower, gaps) = Follower::open(&path, None, Start::End).unwrap();
    assert!(gaps.is_empty());
    assert!(step(&mut follower).0.is_empty());
    append(&path, b"ial\nc\n");
    assert_eq!(step(&mut follower).0, ["partial", "c"]);
}

#[test]
fn a_saved_position_resumes_and_a_file_replaced_while_stopped_is_a_gap() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    let state = dir.path().join("follow.sqlite");
    append(&path, b"1\n2\n");
    {
        let mut store = FollowStore::open(&state, "wazuh-local", 100.0).unwrap();
        assert_eq!(store.position().unwrap(), None);
        let mut follower = start(&path);
        let batch = follower.poll().unwrap();
        let lines = batch.lines.len() as u64;
        let position = follower.advance(batch).unwrap();
        store.commit(&position, &[], lines, 0, 101.0).unwrap();
    }
    append(&path, b"3\n");
    let mut store = FollowStore::open(&state, "wazuh-local", 200.0).unwrap();
    let saved = store.position().unwrap().unwrap();
    assert_eq!(saved.offset, 4);
    let (mut follower, gaps) = Follower::open(&path, Some(&saved), Start::Beginning).unwrap();
    assert!(gaps.is_empty());
    assert_eq!(step(&mut follower).0, ["3"]);
    drop(follower);
    // Stopped at offset 4 of the old file; the unread "3" goes with it.
    fs::rename(&path, dir.path().join("alerts-old.json")).unwrap();
    append(&path, b"4\n");
    let (mut follower, gaps) = Follower::open(&path, Some(&saved), Start::End).unwrap();
    assert_eq!(reasons(&gaps), [GapReason::ReplacedWhileStopped]);
    assert_eq!((gaps[0].ino, gaps[0].offset), (saved.ino, 4));
    let batch = follower.poll().unwrap();
    assert_eq!(texts(&batch), ["4"]);
    let position = follower.advance(batch).unwrap();
    store.commit(&position, &gaps, 1, 0, 201.0).unwrap();
    let report = store.report().unwrap();
    assert_eq!((report.lines, report.gaps, report.gaps_unrecorded), (3, 1, 0));
    assert_eq!(report.position, Some(position));
}

#[test]
fn a_saved_position_in_a_rewritten_file_is_a_gap() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    append(&path, b"1\n2\n");
    let mut follower = start(&path);
    step(&mut follower);
    let saved = follower.position();
    drop(follower);
    fs::OpenOptions::new().write(true).open(&path).unwrap().write_all(b"9\n8\n7\n").unwrap();
    let (mut follower, gaps) = Follower::open(&path, Some(&saved), Start::Beginning).unwrap();
    assert_eq!(reasons(&gaps), [GapReason::Rewritten]);
    assert_eq!(step(&mut follower).0, ["9", "8", "7"]);
}

#[test]
fn only_an_absolute_regular_file_is_followed() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    append(&path, b"1\n");
    let code = |path: &Path| Follower::open(path, None, Start::Beginning).err().map(|e| e.code());
    assert_eq!(code(Path::new("alerts.json")), Some("follow_absolute_path_required"));
    assert_eq!(code(dir.path()), Some("follow_source_refused"));
    assert_eq!(code(&dir.path().join("missing.json")), Some("follow_source_unavailable"));
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert_eq!(code(&link), Some("follow_source_refused"));
    // A second hard link, as a rotating writer keeps, is still a regular file.
    fs::hard_link(&path, dir.path().join("dated.json")).unwrap();
    assert_eq!(code(&path), None);
}

#[test]
fn gap_rows_are_bounded_and_every_gap_is_still_counted() {
    let dir = private_dir();
    let path = dir.path().join("alerts.json");
    append(&path, b"1\n");
    let position = start(&path).position();
    let mut store = FollowStore::open(&dir.path().join("follow.sqlite"), "wazuh-local", 1.0).unwrap();
    let gap = Gap { dev: 1, ino: 2, offset: 3, lost_bytes: Some(4), reason: GapReason::Truncated };
    let many = vec![gap; MAX_GAP_ROWS as usize + 7];
    store.commit(&position, &many, 0, 2, 2.0).unwrap();
    store.commit(&position, &many[..1], 5, 0, 3.0).unwrap();
    let report = store.report().unwrap();
    assert_eq!(report.gaps, MAX_GAP_ROWS as u64 + 8);
    assert_eq!(report.gaps_unrecorded, 8);
    assert_eq!((report.lines, report.oversize_lines), (5, 2));
    assert_eq!(
        FollowStore::open(&dir.path().join("other.sqlite"), "bad label", 1.0).err().map(|e| e.code()),
        Some("follow_source_label")
    );
}

#[test]
fn the_store_remembers_which_paths_a_source_opened() {
    use spudd::follow::{MAX_PATHS_PER_SOURCE, PathHistory};
    let dir = private_dir();
    let db = dir.path().join("follow.sqlite");
    let (a, b) = (dir.path().join("a.json"), dir.path().join("b.json"));
    append(&a, b"one\n");
    append(&b, b"two\n");
    let mut store = FollowStore::open(&db, "feed:x", 1.0).unwrap();
    assert_eq!(store.path_history(&a).unwrap(), PathHistory::NeverSeen);
    let f = start(&a);
    store.commit_opened(&a, &f.position(), &[], &[("started_at_end", 1)], 2.0).unwrap();
    assert_eq!(store.path_history(&a).unwrap(), PathHistory::Seen);
    // Another path, while the position belongs to a recorded one: never seen.
    assert_eq!(store.path_history(&b).unwrap(), PathHistory::NeverSeen);
    assert_eq!(store.counters().unwrap().get("started_at_end"), Some(&1));
    // Another source in the same store knows nothing of it.
    let other = FollowStore::open(&db, "feed:y", 3.0).unwrap();
    assert_eq!(other.path_history(&a).unwrap(), PathHistory::NeverSeen);
    // A position written without a path (as an older build does): unrecorded, never "never seen".
    let mut older = FollowStore::open(&db, "feed:z", 4.0).unwrap();
    older.commit(&f.position(), &[], 0, 0, 5.0).unwrap();
    assert_eq!(older.path_history(&b).unwrap(), PathHistory::Unrecorded);
    // Bounded per source: the oldest paths go first.
    for n in 0..MAX_PATHS_PER_SOURCE + 2 {
        store.commit_opened(&dir.path().join(format!("p{n}")), &f.position(), &[], &[], 10.0 + n as f64).unwrap();
    }
    assert_eq!(store.path_history(&a).unwrap(), PathHistory::NeverSeen);
    assert_eq!(store.path_history(&dir.path().join("p65")).unwrap(), PathHistory::Seen);
    assert_eq!(store.path_history(&dir.path().join("p1")).unwrap(), PathHistory::NeverSeen);
    assert_eq!(store.path_history(&dir.path().join("p2")).unwrap(), PathHistory::Seen);
}
