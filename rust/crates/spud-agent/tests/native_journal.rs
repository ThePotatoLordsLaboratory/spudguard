//! Acceptance fixtures: the native journal helper against a fake
//! `journalctl` stand-in script (no host journal, no network, no real systemd).
#![forbid(unsafe_code)]
use spud_agent::{
    clock::ManualClock,
    journal::{JournalGap, NativeBatch, NativeItem, NativeJournalReader, Resume, ResumeMode},
    journal_helper::{HelperConfig, Initial, JournalHelper, JournalScope},
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
};
use std::{collections::BTreeMap, os::unix::fs::PermissionsExt, path::Path, sync::Arc};

const SCRIPT: &str = r#"#!/bin/sh
PATH=/usr/bin:/bin; export PATH
D=$(dirname "$0")
cf=""; cur=""; lines=""; follow=0; since=-1; files=""
for a in "$@"; do case "$a" in
  --cursor-file=*) cf="${a#--cursor-file=}";;
  --since=@*) since="${a#--since=@}";;
  --cursor=*) cur="${a#--cursor=}";;
  --lines=*) lines="${a#--lines=}";;
  --follow) follow=1;;
  --file=*) files=1;;
esac; done
[ "$1" = "--selftest" ] && exit 0
printf '%s\n' "$*" >> "$D/argv.log"
# As journalctl: an explicit file list fails as a whole for one file it cannot open.
[ -n "$files" ] && [ -e "$D/refuse_files" ] && { echo "Failed to open files: No such file or directory" >&2; exit 1; }
[ -n "$files" ] && [ "$follow" = 1 ] && [ -e "$D/refuse_follow_files" ] && { echo "Failed to open files: No such file or directory" >&2; exit 1; }
# As the real journalctl (systemd 262): only one of --since, --cursor, --cursor-file.
n=0; [ "$since" != "-1" ] && n=$((n+1)); [ -n "$cur" ] && n=$((n+1)); [ -n "$cf" ] && n=$((n+1))
[ "$n" -gt 1 ] && { echo "Please specify only one of --since=, --cursor=, --cursor-file=, and --after-cursor=." >&2; exit 1; }
[ -e "$D/stderr_text" ] && cat "$D/stderr_text" >&2
[ -e "$D/stderr_flood" ] && { head -c 6000000 /dev/zero | tr '\0' 'x' >&2; printf 'END-OF-FLOOD' >&2; }
J="$D/journal.jsonl"
min=-1
if [ -n "$cur" ]; then
  [ -e "$D/reject_cursor" ] && exit 1
  min=$(printf '%s' "$cur" | sed -n 's/.*i=\([0-9][0-9]*\).*/\1/p')
elif [ -n "$cf" ] && [ -s "$cf" ]; then
  n=$(sed -n 's/.*i=\([0-9][0-9]*\).*/\1/p' "$cf"); min=$((n+1))
elif [ "$lines" = "all" ]; then min=0; fi
if [ "$min" -ge 0 ]; then
  lim=1000000; [ -e "$D/crash_after" ] && lim=$(cat "$D/crash_after")
  awk -v min="$min" -v lim="$lim" -v since="$since" 'BEGIN{n=0} { if (match($0,/i=[0-9]+/)) { n=substr($0,RSTART+2,RLENGTH-2)+0 } rt=0; if (match($0,/"__REALTIME_TIMESTAMP":"[0-9]+"/)) { rt=substr($0,RSTART+24,RLENGTH-25)+0 } if (n>=min && (since<0 || rt>=since*1000000)) { print; fflush(); c++; if (c>=lim) exit } }' "$J"
  [ -e "$D/crash_after" ] && exit 3
fi
if [ -e "$D/exit_at_end" ]; then
  [ -n "$cf" ] && printf 's=fake;i=999;b=0;m=0;t=0;x=0' > "$cf"
  exit 0
fi
if [ "$follow" = 1 ]; then exec tail -n 0 -f "$J"; fi
"#;

struct Fake {
    dir: tempfile::TempDir,
}
fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn rec(i: u64, comm: &str, exe: &str, uid: u32, ident: &str, msg: &str, rt_us: i64) -> String {
    format!(
        r#"{{"__CURSOR":"s=fake;i={i};b=1;m=1;t=1;x=1","_BOOT_ID":"boot0","__REALTIME_TIMESTAMP":"{rt_us}","_COMM":"{comm}","_EXE":"{exe}","_UID":"{uid}","SYSLOG_IDENTIFIER":"{ident}","MESSAGE":"{msg}"}}"#
    )
}
/// A verified sudo record whose cursor carries its realtime (`t=`, hex), as journald's do.
fn rec_at(i: u64, rt_us: i64) -> String {
    format!(
        r#"{{"__CURSOR":"s=fake;i={i};b=1;m=1;t={rt_us:x};x=1","_BOOT_ID":"boot0","__REALTIME_TIMESTAMP":"{rt_us}","_COMM":"sudo","_EXE":"/usr/bin/sudo","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"TEST_SECRET"}}"#
    )
}
fn sudo(i: u64) -> String {
    rec(i, "sudo", "/usr/bin/sudo", 0, "sudo", "TEST_SECRET", 1000)
}
impl Fake {
    fn new(lines: &[String]) -> Fake {
        let dir = private();
        let script = dir.path().join("journalctl");
        std::fs::write(&script, SCRIPT).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let f = Fake { dir };
        f.set(lines);
        // Executing a just-written script can race another test thread's fork
        // (ETXTBSY); run it once, retrying, so later spawns are reliable.
        for _ in 0..200 {
            match std::process::Command::new(&script).arg("--selftest").env_clear().status() {
                Ok(_) => break,
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
        f
    }
    fn path(&self) -> std::path::PathBuf {
        self.dir.path().join("journalctl")
    }
    fn set(&self, lines: &[String]) {
        let mut text = lines.join("\n");
        if !lines.is_empty() {
            text.push('\n');
        }
        std::fs::write(self.dir.path().join("journal.jsonl"), text).unwrap();
    }
    fn append(&self, lines: &[String]) {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(self.dir.path().join("journal.jsonl")).unwrap();
        for l in lines {
            writeln!(f, "{l}").unwrap();
        }
    }
    fn flag(&self, name: &str, on: Option<&str>) {
        let p = self.dir.path().join(name);
        match on {
            Some(v) => std::fs::write(p, v).unwrap(),
            None => {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    fn argv(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("argv.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
    fn cursor_file(&self, state: &Path, id: &str) -> String {
        std::fs::read_to_string(state.join("journal-helper").join(format!("{id}.cursor"))).unwrap_or_default()
    }
}

fn cfg(fake: &Fake, state: &Path) -> HelperConfig {
    let mut c = HelperConfig::production(state.join("journal-helper"));
    c.journalctl = fake.path();
    c.initial = Initial::Retained;
    // Deterministic: a generous bound that returns as soon as data/EOF arrives.
    c.first_wait_ms = 3000;
    c.probe_timeout_ms = 5000;
    // These fixtures have no journal files; file selection has its own tests below.
    c.files = None;
    c
}
fn helper(fake: &Fake, state: &Path, clock: &ManualClock) -> JournalHelper {
    JournalHelper::new(cfg(fake, state), "j", Arc::new(clock.clone())).unwrap()
}
/// For calls that are expected to return nothing: a short idle wait.
fn fast(fake: &Fake, state: &Path, clock: &ManualClock) -> JournalHelper {
    let mut c = cfg(fake, state);
    c.first_wait_ms = 150;
    JournalHelper::new(c, "j", Arc::new(clock.clone())).unwrap()
}
fn cursor_of(item: &NativeItem) -> String {
    let (NativeItem::Event(b) | NativeItem::Skip(b)) = item;
    spud_agent::journal::header(b).unwrap().0
}

/// Pull batches until `want` items arrived, committing each batch (as the
/// supervisor does after admission). Returns items, gaps and the commit cursor.
fn pull(
    h: &mut JournalHelper,
    after: &mut Option<String>,
    want: usize,
) -> (Vec<NativeItem>, Vec<JournalGap>, Vec<(&'static str, u64)>) {
    let (mut items, mut gaps, mut counters) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..50 {
        if items.len() >= want {
            break;
        }
        let b: NativeBatch = match h.read_batch(after.as_deref(), 65536, 64) {
            Ok(b) => b,
            Err(_) => break,
        };
        if let Some(g) = b.gap {
            gaps.push(g);
        }
        counters.extend(b.counters);
        if let Some(last) = b.items.last() {
            *after = Some(cursor_of(last));
        }
        items.extend(b.items);
        if !gaps.is_empty() && items.len() >= want {
            break;
        }
    }
    (items, gaps, counters)
}
fn sum(counters: &[(&'static str, u64)], name: &str) -> u64 {
    counters.iter().filter(|(n, _)| *n == name).map(|(_, v)| v).sum()
}
fn events(items: &[NativeItem]) -> usize {
    items.iter().filter(|i| matches!(i, NativeItem::Event(_))).count()
}
fn body(i: &NativeItem) -> String {
    let (NativeItem::Event(b) | NativeItem::Skip(b)) = i;
    String::from_utf8(b.clone()).unwrap()
}

#[test]
fn fake_journalctl_trusted_fields_and_fixed_argv() {
    let lines = [
        sudo(1),
        rec(2, "logger", "/usr/bin/logger", 1000, "sudo", "TEST_SECRET", 1000),
        rec(3, "bash", "/usr/bin/bash", 0, "bash", "TEST_SECRET", 1000),
        rec(4, "sshd", "/usr/sbin/sshd", 0, "sshd", "TEST_SECRET", 1000).replace("\"_UID\"", "\"_SYSTEMD_UNIT\":\"ssh.service\",\"_UID\""),
        r#"{"__CURSOR":"s=fake;i=5;b=1;m=1;t=1;x=1","_BOOT_ID":"boot0","__REALTIME_TIMESTAMP":"1000","_COMM":[115,117,100,111],"SYSLOG_IDENTIFIER":"sudo","MESSAGE":"TEST_SECRET"}"#.to_owned(),
    ];
    let fake = Fake::new(&lines);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut h = helper(&fake, state.path(), &clock);
    let mut after = None;
    let (items, gaps, counters) = pull(&mut h, &mut after, 5);
    assert!(gaps.is_empty());
    assert_eq!((items.len(), events(&items)), (5, 4));
    assert_eq!((sum(&counters, "journal_filtered"), sum(&counters, "journal_identity_unverified")), (1, 2));
    let texts: Vec<String> = items.iter().map(body).collect();
    assert!(texts.iter().all(|t| !t.contains("TEST_SECRET") && !t.contains("MESSAGE")));
    assert!(texts[0].contains("\"SPUD_IDENTITY\":\"verified\""));
    assert!(texts[1].contains("\"SPUD_REASON\":\"comm\"") && texts[1].contains("unverified_claim"));
    assert!(texts[3].contains("\"SPUD_PROFILE\":\"sshd\"") && texts[3].contains("verified"));
    assert!(texts[4].contains("unverified_claim") && texts[4].contains("missing_trusted"));
    // Fixed argv: no shell, no free-form text, message not requested, allowlist and trusted comm matches.
    let argv = fake.argv();
    let first = argv.first().unwrap();
    for needle in [
        "--output=json",
        "--follow",
        "--no-pager",
        "--lines=all",
        "--cursor-file=",
        "journal-helper/j.cursor",
    ] {
        assert!(first.contains(needle), "{needle}");
    }
    assert!(!first.contains("MESSAGE") && !first.contains("--all") && !first.contains("sh -c"));
    // Per-field matches are not passed: each one faults archive hash pages
    // into the unit cgroup. The allowlist is applied on the records below.
    assert!(!first.contains("SYSLOG_IDENTIFIER=") && !first.contains("_COMM=") && !first.contains(" + "));
    // Production scope reads system and user journals: neither scope flag.
    assert!(first.split_whitespace().all(|a| a != "--system" && a != "--user"), "{first}");
}

fn source() -> SourceConfig {
    SourceConfig {
        argv_mode: Default::default(),
        id: "j".into(),
        kind: Kind::NativeJournal,
        path: None,
        expected_uid: spud_store::fs::current_uid(),
        boot_id: String::new(),
        root: None,
        root_id: String::new(),
        interval_ms: 1000,
        message_text: Vec::new(),
        line_text: false,
        detect: false,
        extra_roots: Vec::new(),
        from_start: false,
        coalesce_seconds: 0,
        box_exec: false,
        secret_watch: None,
        product_logins: Vec::new(),
        journal_reader: Default::default(),
        hash_content: false,
        delivery: Default::default(),
        watch_ports: Vec::new(),
        idle_look_ms: None,
        fanout_hosts: 0,
        fanout_ports: 0,
        record_baseline_and_closing: false,
    }
}
fn config(state: &Path) -> Config {
    Config {
        state_dir: state.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![source()],
        tick_ms: 1000,
        max_records: 16,
        max_bytes: 256 * 1024,
        turn: Default::default(),
        spool: Default::default(),
        blackbox: None,
        keep_local: Vec::new(),
        config_sha256: "03".repeat(32),
        uplink: None,
    }
}
fn supervisor(fake: &Fake, state: &Path, clock: &ManualClock, now: i64) -> Supervisor {
    let mut readers: BTreeMap<String, Box<dyn NativeJournalReader>> = BTreeMap::new();
    readers.insert("j".into(), Box::new(helper(fake, state, clock)));
    Supervisor::open(config(state), now, readers).unwrap()
}
fn tick(s: &mut Supervisor, clock: &ManualClock, now: i64) -> bool {
    clock.set(now.max(10_000_000));
    s.tick(now, &Cancellation::default()).unwrap().incomplete
}
fn spool(s: &Supervisor, source: &str) -> Vec<String> {
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source=?1 ORDER BY seq").unwrap();
    st.query_map([source], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| String::from_utf8(r.unwrap()).unwrap())
        .collect()
}
/// Tick (advancing time by 70 s so any backoff has expired) until `done`.
fn drive(s: &mut Supervisor, clock: &ManualClock, now: &mut i64, done: impl Fn(&Supervisor) -> bool) {
    for _ in 0..60 {
        if done(s) {
            return;
        }
        tick(s, clock, *now);
        *now += 70_000;
    }
    assert!(done(s), "supervisor did not reach the expected state");
}
fn cursor_has(s: &Supervisor, needle: &str) -> bool {
    durable_cursor(s).is_some_and(|c| c.contains(needle))
}
fn durable_cursor(s: &Supervisor) -> Option<String> {
    s.db().query_row("SELECT cursor FROM journal_state WHERE stream='j'", [], |r| r.get(0)).ok()
}

#[test]
fn supervisor_persists_cursor_and_resumes_without_duplicates_or_message_text() {
    let fake = Fake::new(&[sudo(1), sudo(2), rec(3, "bash", "/usr/bin/bash", 0, "bash", "x", 1000)]);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut now = 0;
    let mut s = supervisor(&fake, state.path(), &clock, now);
    drive(&mut s, &clock, &mut now, |s| cursor_has(s, "i=3;"));
    assert_eq!(spool(&s, "journal").len(), 2);
    assert_eq!(state::counter(s.db(), "native_journal_accepted").unwrap(), 2);
    assert_eq!(state::counter(s.db(), "native_journal_skipped").unwrap(), 1);
    assert!(spool(&s, "journal").iter().all(|b| !b.contains("TEST_SECRET")));
    let all = spool(&s, "journal").join("\n");
    assert!(all.contains("\"identity\"") || all.contains("verified"));
    drop(s);
    // Restart with the stand-in rewriting its own cursor file far ahead at exit:
    // the durable cursor wins and nothing is skipped.
    fake.flag("exit_at_end", Some(""));
    fake.append(&[sudo(4), sudo(5)]);
    now += 70_000;
    let mut s = supervisor(&fake, state.path(), &clock, now);
    drive(&mut s, &clock, &mut now, |s| cursor_has(s, "i=5;"));
    assert_eq!(spool(&s, "journal").len(), 4, "i=4 and i=5 delivered exactly once");
    // The probe ran (continuity check) before streaming.
    assert!(fake.argv().iter().any(|a| a.contains("--cursor=s=fake;i=3;")));
    drop(s);
    assert!(
        fake.cursor_file(state.path(), "j").contains("i=999"),
        "stand-in wrote it at exit; the reader never trusts it"
    );
    fake.flag("exit_at_end", None);
    fake.append(&[sudo(6)]);
    now += 70_000;
    let mut s = supervisor(&fake, state.path(), &clock, now);
    drive(&mut s, &clock, &mut now, |s| cursor_has(s, "i=6;"));
    assert_eq!(spool(&s, "journal").len(), 5, "restart resumed from i=5, not from the bogus i=999");
    assert_eq!(state::counter(s.db(), "gaps_journal").unwrap_or(0), 0);
    // The fixed argv (no per-field match) is what resumed: all journals (no
    // scope flag), cursor file, and the continuity probe.
    assert!(fake.argv().iter().any(|a| a.contains("--cursor-file=")));
    assert!(fake.argv().iter().all(|a| a.split_whitespace().all(|w| w != "--system" && w != "--user")));
    assert!(fake.argv().iter().all(|a| !a.contains("SYSLOG_IDENTIFIER=") && !a.contains("_COMM=")));
}

#[test]
fn vacuumed_cursor_is_a_visible_gap_then_resumes_from_retained_boundary() {
    let fake = Fake::new(&[sudo(1), sudo(2), sudo(3)]);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut now = 0;
    let mut s = supervisor(&fake, state.path(), &clock, now);
    drive(&mut s, &clock, &mut now, |s| cursor_has(s, "i=3;"));
    drop(s);
    // Vacuum removed i<=4 while the agent was down; retained history is 5,6.
    fake.set(&[sudo(5), sudo(6)]);
    now += 70_000;
    let mut s = supervisor(&fake, state.path(), &clock, now);
    assert!(tick(&mut s, &clock, now), "gap makes the source incomplete");
    now += 70_000;
    assert_eq!(state::counter(s.db(), "journal_vacuum").unwrap(), 1);
    assert_eq!(state::counter(s.db(), "gaps_journal").unwrap(), 1);
    assert!(state::latches(s.db()).unwrap().iter().any(|l| l == "journal_loss"));
    assert!(cursor_has(&s, "i=3;"), "a gap never moves the cursor to now");
    assert_eq!(spool(&s, "journal").len(), 3, "no event is fabricated for the lost range");
    // The next turns stream the retained boundary (5,6) with no further gap.
    drive(&mut s, &clock, &mut now, |s| cursor_has(s, "i=6;"));
    assert_eq!(spool(&s, "journal").len(), 5);
    assert_eq!(state::counter(s.db(), "gaps_journal").unwrap(), 1);
    assert_eq!(state::counter(s.db(), "journal_vacuum").unwrap(), 1);
    assert!(fake.argv().iter().any(|a| a.contains("--lines=all")));
    assert!(fake.argv().iter().all(|a| a.split_whitespace().all(|w| w != "--system" && w != "--user")));
}

#[test]
fn rotated_lineage_and_rejected_cursor_are_gaps_not_jumps_to_now() {
    let fake = Fake::new(&[sudo(1), sudo(2), sudo(3), sudo(4), sudo(5), sudo(6), sudo(7)]);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut h = helper(&fake, state.path(), &clock);
    let mut after = None;
    let (items, gaps, _) = pull(&mut h, &mut after, 7);
    assert_eq!((items.len(), gaps.len()), (7, 0));
    drop(h);
    // Rotation to a fresh lineage whose sequence restarted: nothing at/after the cursor.
    fake.set(&[sudo(1), sudo(2)]);
    let mut h = helper(&fake, state.path(), &clock);
    let g = h.read_batch(after.as_deref(), 65536, 64).unwrap();
    assert_eq!(g.gap, Some(JournalGap::MissingCursor));
    assert!(g.items.is_empty());
    // Then the boundary (the whole retained lineage) is delivered.
    let mut moved = after.clone();
    let (items, gaps, _) = pull(&mut h, &mut moved, 2);
    assert!(gaps.is_empty());
    assert_eq!(items.len(), 2);
    assert!(moved.unwrap().contains("i=2;"));
    drop(h);
    // A cursor the journal refuses outright is the same visible gap.
    fake.flag("reject_cursor", Some(""));
    let mut h = fast(&fake, state.path(), &clock);
    let g = h.read_batch(after.as_deref(), 65536, 64).unwrap();
    assert_eq!(g.gap, Some(JournalGap::MissingCursor));
    // A malformed durable cursor is never passed to journalctl.
    let before = fake.argv().len();
    let g = h.read_batch(Some("s=a;i=1 --evil"), 65536, 64).unwrap();
    assert_eq!(g.gap, Some(JournalGap::MissingCursor));
    assert_eq!(fake.argv().len(), before);
}

#[test]
fn helper_crash_restarts_with_backoff_and_resumes_exactly_once() {
    let lines: Vec<String> = (1..=6).map(sudo).collect();
    let fake = Fake::new(&lines);
    fake.flag("crash_after", Some("2"));
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut h = fast(&fake, state.path(), &clock);
    let mut after = None;
    // First life: two records, then the helper dies.
    let (mut got, mut exits) = (Vec::new(), 0);
    for _ in 0..50 {
        let b = h.read_batch(after.as_deref(), 65536, 64).unwrap();
        exits += sum(&b.counters, "journal_helper_exits");
        if let Some(last) = b.items.last() {
            after = Some(cursor_of(last));
        }
        got.extend(b.items);
        if exits > 0 {
            break;
        }
    }
    assert_eq!((got.len(), exits), (2, 1));
    // Backoff: an immediate retry starts nothing.
    let spawns = fake.argv().len();
    let b = h.read_batch(after.as_deref(), 65536, 64).unwrap();
    assert!(b.items.is_empty());
    assert_eq!(fake.argv().len(), spawns);
    // After the backoff the helper resumes from the durable cursor.
    fake.flag("crash_after", None);
    clock.advance(1500);
    let (items, gaps, _) = pull(&mut h, &mut after, 4);
    assert!(gaps.is_empty());
    let cursors: Vec<String> = items.iter().map(cursor_of).collect();
    assert_eq!(cursors.len(), 4);
    assert!(cursors.iter().zip(3..=6).all(|(c, n)| c.contains(&format!("i={n};"))));
}

#[test]
fn immediate_helper_exit_is_an_error_with_growing_backoff_not_a_spin() {
    let fake = Fake::new(&[]);
    fake.flag("exit_at_end", Some(""));
    let state = private();
    let clock = ManualClock::new(10_000_000);
    // Startup timing is real, unlike the injected backoff clock. Allow the
    // same process startup budget as the other positive helper fixtures.
    let mut h = helper(&fake, state.path(), &clock);
    assert_eq!(h.read_batch(None, 65536, 64).unwrap_err().code(), "journal_helper_exited");
    let n = fake.argv().len();
    assert!(h.read_batch(None, 65536, 64).unwrap().items.is_empty());
    assert_eq!(fake.argv().len(), n, "no respawn inside the backoff window");
    clock.advance(1100);
    assert!(h.read_batch(None, 65536, 64).is_err());
    clock.advance(1500);
    assert!(h.read_batch(None, 65536, 64).unwrap().items.is_empty(), "second backoff is 2 s");
    // A missing helper binary is a distinct, non-gap failure.
    let mut c = cfg(&fake, state.path());
    c.journalctl = fake.dir.path().join("absent");
    let mut h = JournalHelper::new(c, "j", Arc::new(clock.clone())).unwrap();
    assert_eq!(h.read_batch(None, 65536, 64).unwrap_err().code(), "journal_helper_unavailable");
    // A missing journal is reported and retried; the argv stays the fixed
    // all-journals form (no scope flag) with no match built from the record.
    assert!(!fake.argv().is_empty());
    assert!(fake.argv().iter().all(|a| a.split_whitespace().all(|w| w != "--system" && w != "--user")));
    assert!(fake.argv().iter().all(|a| !a.contains("SYSLOG_IDENTIFIER=") && !a.contains("_COMM=")));
    clock.advance(1100);
    assert_eq!(h.read_batch(None, 65536, 64).unwrap_err().code(), "journal_helper_unavailable");
}

#[test]
fn failed_admission_redelivers_the_same_batch_without_rereading() {
    let fake = Fake::new(&[sudo(1), sudo(2), sudo(3)]);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut h = helper(&fake, state.path(), &clock);
    let mut first = h.read_batch(None, 65536, 64).unwrap();
    // The first call may return a partial batch; take whatever it is and redeliver it.
    while first.items.is_empty() {
        first = h.read_batch(None, 65536, 64).unwrap();
    }
    assert!(!first.items.is_empty());
    let spawns = fake.argv().len();
    // Sink full: the durable cursor did not move, so the batch comes back as is.
    let again = h.read_batch(None, 65536, 64).unwrap();
    assert_eq!(again.items, first.items);
    assert!(again.counters.contains(&("journal_batch_redelivered", 1)));
    assert_eq!(fake.argv().len(), spawns, "no restart, nothing skipped");
    // A cursor this reader never produced forces a counted resynchronization
    // and a continuity probe, which here finds the lineage different: a gap.
    let wrong = h.read_batch(Some("s=other;i=1"), 65536, 64).unwrap();
    assert_eq!(wrong.gap, Some(JournalGap::Vacuum));
    let next = h.read_batch(Some("s=other;i=1"), 65536, 64).unwrap();
    assert!(next.counters.contains(&("journal_helper_resyncs", 1)));
}

#[test]
fn catchup_is_bounded_per_call_and_live_records_are_rate_limited() {
    let old: Vec<String> = (1..=300).map(sudo).collect();
    let fake = Fake::new(&old);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut h = helper(&fake, state.path(), &clock);
    let mut after: Option<String> = None;
    let mut seen = Vec::new();
    while seen.len() < 300 {
        let b = h.read_batch(after.as_deref(), 65536, 64).unwrap();
        assert!(b.items.len() <= 64, "event budget per turn");
        let bytes: usize = b.items.iter().map(|i| body(i).len()).sum();
        assert!(bytes <= 64 * 1024);
        if let Some(last) = b.items.last() {
            after = Some(cursor_of(last));
        }
        seen.extend(b.items.iter().map(cursor_of));
    }
    assert_eq!(seen.len(), 300, "catch-up yields in order without skipping the cursor");
    assert!(seen.iter().zip(1..=300).all(|(c, n)| c.contains(&format!("i={n};"))));
    drop(h);
    // Live burst: records stamped "now" are limited to the 50-token burst, then 50/s.
    let now_us = 10_000_000i64 * 1000;
    let live: Vec<String> = (1..=120).map(|i| rec(i, "sudo", "/usr/bin/sudo", 0, "sudo", "x", now_us)).collect();
    fake.set(&live);
    let state2 = private();
    let mut h = fast(&fake, state2.path(), &clock);
    let mut after: Option<String> = None;
    let mut delivered = 0usize;
    let round = |h: &mut JournalHelper, after: &mut Option<String>| -> (usize, bool) {
        let (mut n, mut deferred) = (0, false);
        for _ in 0..400 {
            let b = h.read_batch(after.as_deref(), 65536, 64).unwrap();
            if let Some(last) = b.items.last() {
                *after = Some(cursor_of(last));
            }
            n += b.items.len();
            if b.counters.contains(&("journal_rate_deferred", 1)) {
                deferred = true;
                break;
            }
        }
        (n, deferred)
    };
    let (n, deferred) = round(&mut h, &mut after);
    delivered += n;
    assert!(deferred);
    assert_eq!(delivered, 50, "the burst is exactly the bucket size");
    clock.advance(1000);
    let (n, deferred) = round(&mut h, &mut after);
    assert!(deferred);
    assert_eq!(n, 50, "one second refills 50 tokens; deferred records were kept, not dropped");
    assert!(after.unwrap().contains("i=100;"));
}

#[test]
fn oversize_and_malformed_lines_are_gaps_and_never_stall_the_stream() {
    let big = format!(r#"{{"__CURSOR":"s=fake;i=2;b=1","pad":"{}"}}"#, "x".repeat(70_000));
    let fake = Fake::new(&[sudo(1), big, "not json at all".into(), sudo(3), sudo(4)]);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut h = helper(&fake, state.path(), &clock);
    let mut after = None;
    let (items, gaps, counters) = pull(&mut h, &mut after, 3);
    assert_eq!(items.len(), 3);
    assert!(gaps.len() >= 2 && gaps.iter().all(|g| *g == JournalGap::Truncated));
    assert_eq!((sum(&counters, "journal_oversize_lines"), sum(&counters, "journal_malformed_lines")), (1, 1));
    assert!(cursor_of(items.last().unwrap()).contains("i=4;"));
}

#[test]
fn journal_event_flood_keeps_reader_buffers_bounded() {
    let flood: Vec<String> = (1..=20_000).map(sudo).collect();
    let fake = Fake::new(&flood);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut h = helper(&fake, state.path(), &clock);
    let mut after = None;
    let mut total = 0usize;
    let mut worst_batch_bytes = 0usize;
    for _ in 0..20_000 {
        if total == 20_000 {
            break;
        }
        let b = h.read_batch(after.as_deref(), 65536, 64).unwrap();
        assert!(b.items.len() <= 64);
        worst_batch_bytes = worst_batch_bytes.max(b.items.iter().map(|i| body(i).len()).sum());
        total += b.items.len();
        after = Some(cursor_of(b.items.last().unwrap()));
    }
    assert_eq!(total, 20_000, "flood is drained in bounded turns, none dropped");
    // 64 normalized events (<~400 B each) plus one unacked copy: far below the 256 KiB turn budget.
    assert!(worst_batch_bytes < 64 * 1024, "{worst_batch_bytes}");
    let (items, bytes) = h.buffered();
    assert!(items <= 256 && bytes <= 256 * 1024, "{items} {bytes}");
}

#[test]
fn lost_cursor_with_now_default_replays_retained_history() {
    let fake = Fake::new(&[sudo(10), sudo(11)]);
    let state = private();
    let clock = ManualClock::new(1_000_000);
    let mut c = cfg(&fake, state.path());
    c.initial = Initial::Now;
    let mut h = JournalHelper::new(c, "j", Arc::new(clock)).unwrap();
    let mut after = Some("s=fake;i=1;b=1;m=1;t=1;x=1".to_owned());
    let (items, gaps, _) = pull(&mut h, &mut after, 2);
    assert!(!gaps.is_empty());
    assert_eq!(items.len(), 2);
    assert!(fake.argv().iter().any(|a| a.contains("--follow") && a.contains("--lines=all")));
}

#[test]
fn recycle_rechecks_cursor_that_was_vacuumed_after_delivery() {
    let fake = Fake::new(&[sudo(1)]);
    let state = private();
    let clock = ManualClock::new(1_000_000);
    let mut c = cfg(&fake, state.path());
    c.recycle_bytes = 1;
    let mut h = JournalHelper::new(c, "j", Arc::new(clock)).unwrap();
    let mut after = None;
    assert_eq!(pull(&mut h, &mut after, 1).0.len(), 1);
    fake.set(&[sudo(20)]);
    let b = h.read_batch(after.as_deref(), 65536, 64).unwrap();
    assert!(matches!(b.gap, Some(JournalGap::Vacuum)));
}

#[test]
fn synthetic_account_and_failed_ssh_classes_keep_provenance_separate() {
    use spud_agent::journal_helper::{classify, message_class};
    for (comm, message, expected) in [
        ("useradd", "new user: name=fixture-user, UID=1001", "account_added"),
        ("userdel", "delete user 'fixture-user'", "account_removed"),
        ("sshd", "Failed password for fixture-user from 192.0.2.1 port 1234 ssh2", "ssh_auth_failure"),
    ] {
        let exe = format!("/usr/sbin/{comm}");
        let unit = (comm == "sshd").then_some("ssh.service");
        let verdict = classify(Some(comm), Some(&exe), unit, Some(0), Some(comm)).unwrap();
        assert!(verdict.verified);
        assert_eq!(message_class(verdict.profile, message), Some(expected));
        let forged = classify(Some("logger"), Some("/usr/bin/logger"), unit, Some(1000), Some(comm)).unwrap();
        assert!(!forged.verified);
    }
    // A session closing does not attest the exit status of the cron job.
    assert_eq!(message_class("cron", "pam_unix(cron:session): session closed for user root"), None);
}

#[test]
fn message_text_is_requested_and_sent_only_when_named_and_only_for_verified_records() {
    let lines = [
        sudo(1),
        rec(2, "logger", "/usr/bin/logger", 1000, "sudo", "FORGED_TEXT", 1000),
        rec(3, "sshd", "/usr/sbin/sshd", 0, "sshd", "OTHER_PROFILE_TEXT", 1000)
            .replace("\"_UID\"", "\"_SYSTEMD_UNIT\":\"ssh.service\",\"_UID\""),
    ];
    let fake = Fake::new(&lines);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut c = cfg(&fake, state.path());
    c.message_text = vec!["sudo"];
    let mut h = JournalHelper::new(c, "j", Arc::new(clock.clone())).unwrap();
    let mut after = None;
    let (items, gaps, _) = pull(&mut h, &mut after, 3);
    assert!(gaps.is_empty() && items.len() == 3);
    let texts: Vec<String> = items.iter().map(body).collect();
    assert!(texts[0].contains("\"MESSAGE\":{") && texts[0].contains("TEST_SECRET"));
    assert!(!texts[1].contains("FORGED_TEXT") && !texts[1].contains("\"MESSAGE\""));
    assert!(!texts[2].contains("OTHER_PROFILE_TEXT") && !texts[2].contains("\"MESSAGE\""));
    let argv = fake.argv();
    let first = argv.first().unwrap();
    assert!(first.contains("MESSAGE") && first.contains("_HOSTNAME") && !first.contains("--all"));
}

#[test]
fn message_text_configuration_is_checked_and_cannot_be_added_by_a_policy_candidate() {
    let state = private();
    let mut ok = config(state.path());
    ok.sources[0].message_text = vec!["sshd".into(), "sudo".into(), "su".into(), "cron".into(), "logind".into()];
    ok.validate().unwrap();
    for bad in [vec!["nosuch".to_owned()], vec!["sudo".to_owned(), "sudo".to_owned()]] {
        let mut c = config(state.path());
        c.sources[0].message_text = bad;
        assert!(c.validate().is_err());
    }
    // Only a native_journal source may carry the option.
    let mut other = config(state.path());
    other.sources[0].kind = Kind::FimExtended;
    other.sources[0].message_text = vec!["sudo".into()];
    assert!(other.validate().is_err());
    // A candidate that adds text to a source the ceiling did not allow is an escalation.
    let base = config(state.path());
    assert!(base.narrow(&ok).is_err());
    // The TOML spelling.
    let toml = r#"
state_dir = "/var/lib/spud-agent"
device = "0101010101010101010101010101010101010101010101010101010101010101"
epoch = 1
policy_digest = "0202020202020202020202020202020202020202020202020202020202020202"
[[sources]]
id = "journal"
kind = "native_journal"
message_text = ["sshd", "sudo"]
"#;
    let parsed: Config = toml::from_str(toml).unwrap();
    assert_eq!(parsed.sources[0].message_text, ["sshd", "sudo"]);
}

#[test]
fn exit_keeps_a_bounded_scrubbed_tail_of_standard_error() {
    let fake = Fake::new(&[]);
    fake.flag("exit_at_end", Some(""));
    fake.flag("stderr_text", Some("old line\nFailed to get boot id: \"No such file\" \\ \u{e9}\u{1b}[31m\n"));
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut h = helper(&fake, state.path(), &clock);
    assert_eq!(h.read_batch(None, 65536, 64).unwrap_err().code(), "journal_helper_exited");
    let words = h.last_words().expect("the helper said something");
    assert!(words.contains("Failed to get boot id"), "{words}");
    assert!(words.len() <= 240 && words.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\'), "{words}");
    assert!(!words.contains('\u{1b}'));
    assert!(h.last_words().is_none(), "taken once");
    // Silent failure: no words, so nothing is added anywhere.
    fake.flag("stderr_text", None);
    clock.advance(70_000);
    assert!(h.read_batch(None, 65536, 64).is_err());
    assert!(h.last_words().is_none());
}

#[test]
fn a_flood_on_standard_error_neither_blocks_nor_grows() {
    let fake = Fake::new(&[]);
    fake.flag("exit_at_end", Some(""));
    fake.flag("stderr_flood", Some(""));
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut h = helper(&fake, state.path(), &clock);
    let began = std::time::Instant::now();
    assert!(h.read_batch(None, 65536, 64).is_err());
    assert!(began.elapsed() < std::time::Duration::from_secs(20));
    let words = h.last_words().unwrap();
    assert!(words.len() <= 240 && words.ends_with("END-OF-FLOOD"), "{}", words.len());
}

/// Like `tick`, but the helper's clock moves with the supervisor's.
fn tick_at(s: &mut Supervisor, clock: &ManualClock, now: i64) {
    clock.set(10_000_000 + now);
    s.tick(now, &Cancellation::default()).unwrap();
}
fn failing_supervisor(fake: &Fake, state: &Path, clock: &ManualClock, now: i64) -> Supervisor {
    fake.flag("exit_at_end", Some(""));
    fake.flag("stderr_text", Some("Failed to get boot id: No such file or directory\n"));
    supervisor(fake, state, clock, now)
}
fn latest_rich(s: &Supervisor) -> spud_proto::Value {
    let bodies: Vec<Vec<u8>> = {
        let mut st = s.db().prepare("SELECT body FROM spool WHERE source='health' ORDER BY seq DESC").unwrap();
        st.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap().map(|r| r.unwrap()).collect()
    };
    bodies
        .iter()
        .map(|b| spud_proto::strict::parse(b, &spud_proto::strict::Limits::EVENT).unwrap())
        .map(|v| v.get("body").unwrap().get("data").unwrap().clone())
        .find(|d| d.get("rich").and_then(|r| r.as_bool()) == Some(true))
        .expect("a rich health record")
}

#[test]
fn failing_source_shows_its_cause_in_the_rich_record_and_nothing_extra_otherwise() {
    let fake = Fake::new(&[]);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut s = failing_supervisor(&fake, state.path(), &clock, 0);
    tick_at(&mut s, &clock, 0);
    let rich = latest_rich(&s);
    let row = rich.get("sources").unwrap().as_array().unwrap()[0].as_array().unwrap().clone();
    assert_eq!(row[0].as_str(), Some("j"));
    assert_eq!(row[1].as_str(), Some("journal_helper_exited"));
    assert_eq!(row[8].as_str(), Some("native_journal"));
    assert!(row[9].as_str().unwrap().contains("Failed to get boot id"));
    assert_eq!(row.len(), 10);
    assert!(rich.get("sources_omitted").is_none());
    // Healthy again: the cause goes, and the entry is the nine-member form.
    fake.flag("exit_at_end", None);
    fake.flag("stderr_text", None);
    fake.set(&[sudo(1)]);
    for now in [70_000, 140_000, 210_000] {
        tick_at(&mut s, &clock, now);
    }
    assert!(cursor_has(&s, "i=1;"));
    let left: i64 = s.db().query_row("SELECT count(*) FROM endpoint_source_detail", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 0);
}

#[test]
fn a_restart_tries_a_failed_source_at_once_and_keeps_its_delay() {
    let fake = Fake::new(&[]);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut s = failing_supervisor(&fake, state.path(), &clock, 0);
    for now in [0, 2000, 6000, 14_000] {
        tick_at(&mut s, &clock, now);
    }
    let (next, backoff): (i64, i64) =
        s.db().query_row("SELECT next_ms,backoff_ms FROM endpoint_sources WHERE id='j'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert!(next > 14_000 && backoff >= 8000, "{next} {backoff}");
    drop(s);
    // Restarted with the fault still there: one attempt at once, then the saved
    // delay grows from where it was (16 s to 32 s), it does not start over.
    let mut s = supervisor(&fake, state.path(), &clock, 15_000);
    let due: i64 = s.db().query_row("SELECT next_ms FROM endpoint_sources WHERE id='j'", [], |r| r.get(0)).unwrap();
    assert_eq!(due, 15_000);
    tick_at(&mut s, &clock, 15_000);
    let (status, next, backoff): (String, i64, i64) = s
        .db()
        .query_row("SELECT status,next_ms,backoff_ms FROM endpoint_sources WHERE id='j'", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!((status.as_str(), next, backoff), ("journal_helper_exited", 47_000, 32_000));
    drop(s);
    // The fault is fixed and the service restarts: the very next turn shows it.
    fake.flag("exit_at_end", None);
    fake.flag("stderr_text", None);
    fake.set(&[sudo(1)]);
    let mut s = supervisor(&fake, state.path(), &clock, 16_000);
    tick_at(&mut s, &clock, 16_000);
    let status: String = s.db().query_row("SELECT status FROM endpoint_sources WHERE id='j'", [], |r| r.get(0)).unwrap();
    assert_eq!(status, "ok");
}

#[test]
fn cursor_saved_by_a_system_scope_build_resumes_after_it_in_all_scope() {
    // An earlier build read with `--system` and committed i=3. The upgraded
    // reader (no scope flag) is handed that durable cursor: it probes it
    // (inclusive), resumes strictly after it, and delivers each later record
    // exactly once: nothing at or before i=3 again, nothing lost, no gap.
    let fake = Fake::new(&[sudo(1), sudo(2), sudo(3)]);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut old_cfg = cfg(&fake, state.path());
    old_cfg.scope = JournalScope::System;
    let mut old = JournalHelper::new(old_cfg, "j", Arc::new(clock.clone())).unwrap();
    let mut after = None;
    let (items, gaps, _) = pull(&mut old, &mut after, 3);
    assert!(gaps.is_empty());
    assert_eq!(items.len(), 3);
    drop(old);
    assert!(fake.argv().iter().all(|a| a.split_whitespace().any(|w| w == "--system")));
    let saved = after.clone().unwrap();
    assert!(saved.contains("i=3;"));
    // Records written meanwhile, as a user journal would add them.
    fake.append(&[rec(4, "sudo", "/usr/bin/sudo", 1000, "sudo", "TEST_SECRET", 1000), sudo(5)]);
    let calls_before = fake.argv().len();
    let mut new = helper(&fake, state.path(), &clock);
    let (items, gaps, counters) = pull(&mut new, &mut after, 2);
    assert!(gaps.is_empty(), "{gaps:?}");
    assert_eq!(sum(&counters, "journal_helper_resyncs"), 0);
    let cursors: Vec<String> = items.iter().map(cursor_of).collect();
    assert_eq!(cursors.len(), 2, "{cursors:?}");
    assert!(cursors[0].contains("i=4;") && cursors[1].contains("i=5;"), "{cursors:?}");
    // Nothing more: no second copy of anything.
    drop(new);
    let (more, _, _) = pull(&mut fast(&fake, state.path(), &clock), &mut after.clone(), 1);
    assert!(more.is_empty());
    let new_calls = &fake.argv()[calls_before..];
    // The probe of the saved cursor, then the follow from it, both in all scope.
    assert!(new_calls.iter().any(|a| a.contains(&format!("--cursor={saved}"))), "{new_calls:?}");
    assert!(new_calls.iter().any(|a| a.contains("--follow") && a.contains("--cursor-file=")));
    assert!(new_calls.iter().all(|a| a.split_whitespace().all(|w| w != "--system" && w != "--user")));
}

/// "Now" in the bounded-resumption tests (ms and s): a plausible wall clock.
const NOW_MS: i64 = 1_800_000_000_000;
const NOW_S: i64 = NOW_MS / 1000;
fn us(s: i64) -> i64 {
    s * 1_000_000
}
/// The follow argv `journalctl` was last started with, after the fixed fields.
fn last_follow_tail(fake: &Fake) -> String {
    let argv = fake.argv();
    let line = argv.iter().rev().find(|a| a.contains("--follow")).expect("a follow start").clone();
    assert!(line.starts_with("--output=json --no-pager --output-fields="), "{line}");
    line.split_once(" --follow ").unwrap().1.to_owned()
}
/// Read one batch after a lost cursor: the gap, with where the reader resumes.
fn lose(h: &mut JournalHelper, after: &str) -> Option<Resume> {
    let b = h.read_batch(Some(after), 65536, 64).unwrap();
    assert!(matches!(b.gap, Some(JournalGap::Vacuum | JournalGap::MissingCursor)), "{:?}", b.gap);
    assert!(b.items.is_empty());
    b.resume
}

#[test]
fn lost_cursor_resumes_one_overlap_before_the_last_delivered_record_not_from_the_start() {
    // The last delivered record (i=5) was ten minutes ago; vacuum removed it. The
    // journal still holds a record from two hours ago, one inside the one-minute
    // overlap, and two newer ones.
    let last = NOW_S - 600;
    let fake = Fake::new(&[rec_at(10, us(NOW_S - 7200)), rec_at(11, us(last - 30)), rec_at(12, us(last + 10)), rec_at(13, us(NOW_S - 60))]);
    let state = private();
    let clock = ManualClock::new(NOW_MS);
    let mut h = helper(&fake, state.path(), &clock);
    let saved = format!("s=fake;i=5;b=1;m=1;t={:x};x=1", us(last));
    let plan = Resume { mode: ResumeMode::SinceLastDelivered, since_s: Some(last - 60) };
    assert_eq!(lose(&mut h, &saved), Some(plan));
    // The follow start: exactly the bounded `--since`, with no tail limit, and no cursor file.
    let mut after = Some(saved);
    let b = h.read_batch(after.as_deref(), 65536, 64).unwrap();
    assert_eq!(b.resume, Some(plan), "the start reports its mode");
    assert_eq!(
        last_follow_tail(&fake),
        format!("--since=@{} --lines=all", last - 60)
    );
    assert_eq!(fake.cursor_file(state.path(), "j"), "");
    let mut items = b.items;
    if let Some(l) = items.last() {
        after = Some(cursor_of(l));
    }
    let (more, gaps, _) = pull(&mut h, &mut after, 3 - items.len());
    assert!(gaps.is_empty());
    items.extend(more);
    // The two-hour-old record is not read again; the one inside the overlap is (it may be a repeat).
    let cursors: Vec<String> = items.iter().map(cursor_of).collect();
    assert_eq!(cursors.len(), 3, "{cursors:?}");
    assert!(cursors[0].contains("i=11;") && cursors[1].contains("i=12;") && cursors[2].contains("i=13;"), "{cursors:?}");
    assert!(fake.argv().iter().all(|a| !(a.contains("--follow") && a.contains("--lines=all") && !a.contains("--since=@"))));
    // Once a record is committed the next start is from its cursor again.
    let b = h.read_batch(after.as_deref(), 65536, 64).unwrap();
    assert!(b.gap.is_none() && b.resume.is_none(), "no restart while streaming");
}

#[test]
fn lost_cursor_never_resumes_earlier_than_the_maximum_look_back() {
    // The last delivered record is three days old: resume six hours back, not three days.
    let last = NOW_S - 3 * 86_400;
    let fake = Fake::new(&[rec_at(10, us(last + 60)), rec_at(11, us(NOW_S - 6 * 3600 + 5)), rec_at(12, us(NOW_S - 10))]);
    let state = private();
    let clock = ManualClock::new(NOW_MS);
    let mut h = helper(&fake, state.path(), &clock);
    let saved = format!("s=fake;i=5;b=1;m=1;t={:x};x=1", us(last));
    let plan = Resume { mode: ResumeMode::MaxLookback, since_s: Some(NOW_S - 6 * 3600) };
    assert_eq!(lose(&mut h, &saved), Some(plan));
    let mut after = Some(saved);
    let (items, gaps, _) = pull(&mut h, &mut after, 2);
    assert!(gaps.is_empty());
    assert_eq!(last_follow_tail(&fake), format!("--since=@{} --lines=all", NOW_S - 6 * 3600));
    let cursors: Vec<String> = items.iter().map(cursor_of).collect();
    assert_eq!(cursors.len(), 2, "{cursors:?}");
    assert!(cursors[0].contains("i=11;") && cursors[1].contains("i=12;"), "{cursors:?}");
    // A last time in the future (the clock went back) resumes one overlap before now, not later.
    let ahead = format!("s=fake;i=5;b=1;m=1;t={:x};x=1", us(NOW_S + 3600));
    assert_eq!(h.resume_after_loss(Some(&ahead), NOW_MS), Resume { mode: ResumeMode::SinceLastDelivered, since_s: Some(NOW_S - 60) });
}

#[test]
fn lost_cursor_with_no_known_time_starts_as_a_first_start_would() {
    // A cursor without a `t=` field: no time to resume from.
    let fake = Fake::new(&[rec_at(10, us(NOW_S - 7200)), rec_at(11, us(NOW_S - 10))]);
    let state = private();
    let clock = ManualClock::new(NOW_MS);
    let saved = "s=fake;i=5;b=1;m=1;x=1";
    // Production first start (`Initial::Now`): from now, nothing retained re-read.
    let mut c = cfg(&fake, state.path());
    c.initial = Initial::Now;
    c.first_wait_ms = 150;
    let mut h = JournalHelper::new(c, "j", Arc::new(clock.clone())).unwrap();
    let now = Resume { mode: ResumeMode::Now, since_s: None };
    assert_eq!(lose(&mut h, saved), Some(now));
    let b = h.read_batch(Some(saved), 65536, 64).unwrap();
    assert_eq!(b.resume, Some(now));
    assert!(b.items.is_empty());
    assert_eq!(
        last_follow_tail(&fake),
        format!("--cursor-file={} --lines=0", state.path().join("journal-helper/j.cursor").display())
    );
    drop(h);
    // A malformed cursor carries no trusted time either.
    let h = helper(&fake, state.path(), &clock);
    assert_eq!(h.resume_after_loss(Some("s=a;i=1;t=zz --evil"), NOW_MS), Resume { mode: ResumeMode::Retained, since_s: None });
    // Configured to replay retained history on a first start: that, as before.
    let mut h = helper(&fake, state.path(), &clock);
    assert_eq!(lose(&mut h, saved), Some(Resume { mode: ResumeMode::Retained, since_s: None }));
    let mut after = Some(saved.to_owned());
    let (items, _, _) = pull(&mut h, &mut after, 2);
    assert_eq!(items.len(), 2);
    assert!(last_follow_tail(&fake).ends_with("/j.cursor --lines=all"));
}

#[test]
fn gap_record_says_where_the_reader_resumed_and_health_shows_the_last_start() {
    // Supervisor clock: the helper reads 10_000_000 ms (10_000 s) as now.
    let fake = Fake::new(&[rec_at(1, us(9_390)), rec_at(2, us(9_395)), rec_at(3, us(9_400))]);
    let state = private();
    let clock = ManualClock::new(10_000_000);
    let mut now = 0;
    let mut s = supervisor(&fake, state.path(), &clock, now);
    drive(&mut s, &clock, &mut now, |s| cursor_has(s, "i=3;"));
    let first: (String, Option<i64>) =
        s.db().query_row("SELECT mode,since_s FROM journal_resume WHERE stream='j'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(first, ("retained".to_owned(), None), "a first start with the test's configured mode");
    drop(s);
    // Vacuum removed i=3 while the agent was down. i=4 is before the overlap; i=5 inside it.
    fake.set(&[rec_at(4, us(9_000)), rec_at(5, us(9_350)), rec_at(6, us(9_500))]);
    now += 70_000;
    let mut s = supervisor(&fake, state.path(), &clock, now);
    assert!(tick(&mut s, &clock, now), "gap makes the source incomplete");
    now += 70_000;
    assert_eq!(state::counter(s.db(), "journal_vacuum").unwrap(), 1);
    assert!(state::latches(s.db()).unwrap().iter().any(|l| l == "journal_loss" || l == "source_loss"));
    let (reason, resumed): (String, Option<String>) = s
        .db()
        .query_row("SELECT reason,new_ref FROM gaps WHERE source='journal'", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    assert_eq!((reason.as_str(), resumed.as_deref()), ("journal_vacuum", Some("since_last_delivered@9340")));
    drive(&mut s, &clock, &mut now, |s| cursor_has(s, "i=6;"));
    assert_eq!(spool(&s, "journal").len(), 5, "i=4 is not read again");
    let gap_events = spool(&s, "gap");
    assert_eq!(gap_events.len(), 1, "{gap_events:?}");
    assert!(gap_events[0].contains("\"reason\":\"journal_vacuum\""), "{}", gap_events[0]);
    assert!(gap_events[0].contains("\"resume_mode\":\"since_last_delivered\""), "{}", gap_events[0]);
    assert!(gap_events[0].contains("\"resume_since_s\":9340"), "{}", gap_events[0]);
    assert_eq!(state::counter(s.db(), "journal_resume_since_last_delivered").unwrap(), 1);
    assert_eq!(state::counter(s.db(), "journal_resume_retained").unwrap(), 1);
    // The rich health record lists the last start of the reader.
    tick_at(&mut s, &clock, now + 3_600_000);
    let rich = latest_rich(&s);
    let rows = rich.get("journal_resume").expect("journal_resume").as_array().unwrap().clone();
    assert_eq!(rows.len(), 1);
    let row = rows[0].as_array().unwrap();
    assert_eq!(row[0].as_str(), Some("j"));
    assert!(matches!(row[1].as_str(), Some("since_last_delivered" | "cursor")), "{row:?}");
}

// ------------------------------------------------- journal file selection

const SID: &str = "111111110102030405060708090a0b0c";
const MID: &str = "0123456789abcdef0123456789abcdef";
/// A verified sudo record whose cursor has a journald sequence-number id.
fn srec(i: u64) -> String {
    format!(
        r#"{{"__CURSOR":"s={SID};i={i};b=1;m=1;t=1;x=1","_BOOT_ID":"boot0","__REALTIME_TIMESTAMP":"1000","_COMM":"sudo","_EXE":"/usr/bin/sudo","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"TEST_SECRET"}}"#
    )
}
fn scur(i: u64) -> String {
    format!("s={SID};i={i};b=1;m=1;t=1;x=1")
}
fn sid_bytes(hex: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}
/// A journal file holding only a journald header (state 1 online, 2 archived).
fn journal_file(path: &Path, state: u8, seqnum_id: [u8; 16], tail_seq: u64) {
    let mut b = vec![0u8; 4096];
    b[..8].copy_from_slice(b"LPKSHHRH");
    b[12..16].copy_from_slice(&0x1cu32.to_le_bytes());
    b[16] = state;
    b[72..88].copy_from_slice(&seqnum_id);
    b[88..96].copy_from_slice(&272u64.to_le_bytes());
    b[152..160].copy_from_slice(&tail_seq.to_le_bytes());
    b[160..168].copy_from_slice(&tail_seq.to_le_bytes());
    std::fs::write(path, b).unwrap();
}
/// A journal tree: `run/` (empty) and `var/<machine id>/` with active files,
/// archives before and at the cursor `i=3`, and one of another sequence id.
struct Tree {
    dir: tempfile::TempDir,
}
impl Tree {
    fn new() -> Tree {
        let dir = private();
        std::fs::write(dir.path().join("machine-id"), format!("{MID}\n")).unwrap();
        let t = Tree { dir };
        let v = t.var();
        std::fs::create_dir_all(&v).unwrap();
        std::fs::create_dir_all(t.dir.path().join("run")).unwrap();
        let id = sid_bytes(SID);
        journal_file(&v.join("system.journal"), 1, id, 9);
        journal_file(&v.join("user-1000.journal"), 1, id, 8);
        journal_file(&v.join(format!("system@{SID}-0000000000000001-0000000000000001.journal")), 2, id, 2);
        journal_file(&v.join(format!("system@{SID}-0000000000000003-0000000000000002.journal")), 2, id, 3);
        journal_file(&v.join(format!("user-1000@{SID}-0000000000000001-0000000000000001.journal")), 2, id, 1);
        journal_file(&v.join("system@0006000000000003-4444444444444444.journal~"), 1, [7; 16], 1);
        std::fs::write(v.join("notes.txt"), "not a journal").unwrap();
        t
    }
    fn var(&self) -> std::path::PathBuf {
        self.dir.path().join("var").join(MID)
    }
    fn selection(&self) -> spud_agent::journal_files::FileSelection {
        spud_agent::journal_files::FileSelection {
            roots: vec![self.dir.path().join("run"), self.dir.path().join("var")],
            machine_id: self.dir.path().join("machine-id"),
            rescan_ms: 1000,
        }
    }
}
fn files_cfg(fake: &Fake, state: &Path, tree: &Tree) -> HelperConfig {
    let mut c = cfg(fake, state);
    c.files = Some(tree.selection());
    c
}
/// Counters a start leaves for the next call (they are reported one call later).
fn later_counters(h: &mut JournalHelper, after: &Option<String>) -> Vec<(&'static str, u64)> {
    h.read_batch(after.as_deref(), 65536, 64).unwrap().counters
}
/// The base names named with `--file=` in one logged argv line.
fn named_files(line: &str) -> Vec<String> {
    let mut v: Vec<String> = line
        .split_whitespace()
        .filter_map(|w| w.strip_prefix("--file="))
        .map(|p| Path::new(p).file_name().unwrap().to_str().unwrap().to_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn a_cursor_start_names_only_files_that_can_hold_later_records_and_delivers_the_same_records() {
    let fake = Fake::new(&[srec(1), srec(2), srec(3), srec(4), srec(5)]);
    let state = private();
    let tree = Tree::new();
    let clock = ManualClock::new(1_000_000);
    let mut h = JournalHelper::new(files_cfg(&fake, state.path(), &tree), "j", Arc::new(clock.clone())).unwrap();
    let mut after = Some(scur(3));
    let (items, gaps, mut counters) = pull(&mut h, &mut after, 2);
    counters.extend(later_counters(&mut h, &after));
    assert!(gaps.is_empty(), "{gaps:?}");
    assert_eq!(items.iter().map(cursor_of).collect::<Vec<_>>(), [scur(4), scur(5)]);
    assert_eq!(sum(&counters, "journal_files_narrowed"), 1);
    assert_eq!(sum(&counters, "journal_files_wide") + sum(&counters, "journal_probe_widened"), 0);
    let argv = fake.argv();
    let expect = [
        "system.journal".to_owned(),
        format!("system@{SID}-0000000000000003-0000000000000002.journal"),
        "system@0006000000000003-4444444444444444.journal~".to_owned(),
        "user-1000.journal".to_owned(),
    ];
    let mut expect = expect.to_vec();
    expect.sort();
    // The continuity probe and the follow stream use the same list: the active files, the
    // archive whose tail is the cursor's own entry, and the file of another sequence id.
    let probe = argv.iter().find(|a| a.contains(&format!("--cursor={}", scur(3)))).unwrap();
    assert_eq!(named_files(probe), expect, "{probe}");
    let follow = argv.iter().find(|a| a.contains("--follow")).unwrap();
    assert_eq!(named_files(follow), expect, "{follow}");
    assert!(follow.contains("--cursor-file=") && follow.contains("--lines=all"), "{follow}");
    assert_eq!(argv.len(), 2, "one probe, one stream: {argv:?}");
}

#[test]
fn a_rotation_restarts_the_stream_from_the_durable_cursor_over_the_new_list_without_repeats() {
    let fake = Fake::new(&[srec(1), srec(2), srec(3), srec(4)]);
    let state = private();
    let tree = Tree::new();
    let clock = ManualClock::new(1_000_000);
    let mut h = JournalHelper::new(files_cfg(&fake, state.path(), &tree), "j", Arc::new(clock.clone())).unwrap();
    let mut after = Some(scur(3));
    assert_eq!(pull(&mut h, &mut after, 1).0.len(), 1);
    // Nothing changed: no restart, however often it is checked.
    clock.advance(1500);
    let quiet = h.read_batch(after.as_deref(), 65536, 64).unwrap();
    assert!(quiet.items.is_empty() && quiet.gap.is_none());
    assert_eq!(fake.argv().len(), 2);
    // journald archives the active file under an `@` name and starts a new one.
    let v = tree.var();
    let archived = format!("system@{SID}-0000000000000004-0000000000000003.journal");
    std::fs::rename(v.join("system.journal"), v.join(&archived)).unwrap();
    journal_file(&v.join("system.journal"), 1, sid_bytes(SID), 0);
    // Within the re-listing interval the change is not yet seen.
    clock.advance(10);
    let idle = h.read_batch(after.as_deref(), 65536, 64).unwrap();
    assert!(idle.items.is_empty());
    assert_eq!(fake.argv().len(), 2);
    // (The stand-in's old stream would see these too; a real one would not, it lost the file.)
    fake.append(&[srec(5), srec(6)]);
    clock.advance(1000);
    let (items, gaps, mut counters) = pull(&mut h, &mut after, 2);
    counters.extend(later_counters(&mut h, &after));
    assert!(gaps.is_empty(), "{gaps:?}");
    assert_eq!(items.iter().map(cursor_of).collect::<Vec<_>>(), [scur(5), scur(6)], "each record once");
    assert_eq!(sum(&counters, "journal_files_changed"), 1);
    let argv = fake.argv();
    let probe = argv.iter().rev().find(|a| a.contains(&format!("--cursor={}", scur(4)))).unwrap();
    assert!(named_files(probe).contains(&archived), "the archived file is read after the restart: {probe}");
    assert!(named_files(probe).contains(&"system.journal".to_owned()));
}

#[test]
fn a_new_users_journal_file_also_restarts_the_stream() {
    let fake = Fake::new(&[srec(3), srec(4)]);
    let state = private();
    let tree = Tree::new();
    let clock = ManualClock::new(1_000_000);
    let mut h = JournalHelper::new(files_cfg(&fake, state.path(), &tree), "j", Arc::new(clock.clone())).unwrap();
    let mut after = Some(scur(3));
    assert_eq!(pull(&mut h, &mut after, 1).0.len(), 1);
    journal_file(&tree.var().join("user-1001.journal"), 1, sid_bytes(SID), 0);
    clock.advance(1000);
    let mut counters = h.read_batch(after.as_deref(), 65536, 64).unwrap().counters;
    counters.extend(later_counters(&mut h, &after));
    assert_eq!(sum(&counters, "journal_files_changed"), 1, "{counters:?}");
    let last = fake.argv().last().unwrap().clone();
    assert!(named_files(&last).contains(&"user-1001.journal".to_owned()), "{last}");
}

#[test]
fn a_start_from_now_names_the_active_files_only() {
    let fake = Fake::new(&[]);
    let state = private();
    let tree = Tree::new();
    let clock = ManualClock::new(1_000_000);
    let mut c = files_cfg(&fake, state.path(), &tree);
    c.initial = Initial::Now;
    c.first_wait_ms = 150;
    let mut h = JournalHelper::new(c, "j", Arc::new(clock)).unwrap();
    let b = h.read_batch(None, 65536, 64).unwrap();
    assert!(b.items.is_empty() && b.gap.is_none());
    let argv = fake.argv();
    assert_eq!(argv.len(), 1);
    assert_eq!(named_files(&argv[0]), ["system.journal", "user-1000.journal"]);
    assert!(argv[0].contains("--lines=0"), "{}", argv[0]);
}

#[test]
fn a_narrowed_probe_that_misses_the_cursor_is_asked_again_of_every_file_and_is_no_gap() {
    let fake = Fake::new(&[srec(3), srec(4)]);
    let state = private();
    let tree = Tree::new();
    let clock = ManualClock::new(1_000_000);
    // journalctl refuses any explicit list (a file vacuumed after it was listed, say).
    fake.flag("refuse_files", Some(""));
    let mut h = JournalHelper::new(files_cfg(&fake, state.path(), &tree), "j", Arc::new(clock)).unwrap();
    let mut after = Some(scur(3));
    let (items, gaps, mut counters) = pull(&mut h, &mut after, 1);
    counters.extend(later_counters(&mut h, &after));
    assert!(gaps.is_empty(), "a refused list is not a lost cursor: {gaps:?}");
    assert_eq!(items.iter().map(cursor_of).collect::<Vec<_>>(), [scur(4)]);
    assert_eq!(sum(&counters, "journal_probe_widened"), 1);
    assert_eq!(sum(&counters, "journal_files_wide"), 1);
    let argv = fake.argv();
    assert_eq!(argv.len(), 3, "narrowed probe, probe of every file, stream: {argv:?}");
    assert!(!named_files(&argv[0]).is_empty());
    assert!(named_files(&argv[1]).is_empty() && named_files(&argv[2]).is_empty());
}

#[test]
fn a_narrowed_stream_that_exits_at_once_falls_back_to_every_file_without_an_error() {
    let fake = Fake::new(&[srec(3), srec(4)]);
    let state = private();
    let tree = Tree::new();
    let clock = ManualClock::new(1_000_000);
    fake.flag("refuse_follow_files", Some(""));
    let mut h = JournalHelper::new(files_cfg(&fake, state.path(), &tree), "j", Arc::new(clock)).unwrap();
    let mut after = Some(scur(3));
    let first = h.read_batch(after.as_deref(), 65536, 64).expect("no error for a refused list");
    assert!(first.items.is_empty() && first.gap.is_none());
    assert!(first.counters.contains(&("journal_files_fallback", 1)), "{:?}", first.counters);
    let (items, gaps, _) = pull(&mut h, &mut after, 1);
    assert!(gaps.is_empty());
    assert_eq!(items.iter().map(cursor_of).collect::<Vec<_>>(), [scur(4)]);
    let argv = fake.argv();
    let follows: Vec<_> = argv.iter().filter(|a| a.contains("--follow")).collect();
    assert_eq!(follows.len(), 2, "{argv:?}");
    assert!(!named_files(follows[0]).is_empty() && named_files(follows[1]).is_empty());
}

#[test]
fn an_unrecognised_journal_file_leaves_the_choice_to_journalctl() {
    let fake = Fake::new(&[srec(3), srec(4)]);
    let state = private();
    let tree = Tree::new();
    std::fs::write(tree.var().join(format!("system@{SID}-0000000000000009-0000000000000009.journal")), b"garbage")
        .unwrap();
    let clock = ManualClock::new(1_000_000);
    let mut h = JournalHelper::new(files_cfg(&fake, state.path(), &tree), "j", Arc::new(clock)).unwrap();
    let mut after = Some(scur(3));
    let (items, gaps, mut counters) = pull(&mut h, &mut after, 1);
    counters.extend(later_counters(&mut h, &after));
    assert!(gaps.is_empty());
    assert_eq!(items.len(), 1);
    assert_eq!(sum(&counters, "journal_files_wide"), 1);
    assert!(fake.argv().iter().all(|a| named_files(a).is_empty()), "{:?}", fake.argv());
}

// ------------------------------------------- windowed catch-up

/// One journal file of the test id holding entries `head..=tail` (`n` entries; 0: empty).
fn journal_range(path: &Path, state: u8, head: u64, tail: u64, n: u64) {
    journal_file(path, state, sid_bytes(SID), tail);
    let mut b = std::fs::read(path).unwrap();
    b[152..160].copy_from_slice(&n.to_le_bytes());
    b[168..176].copy_from_slice(&head.to_le_bytes());
    std::fs::write(path, b).unwrap();
}
const SA: &str = "system@111111110102030405060708090a0b0c-0000000000000001-0000000000000001.journal";
const UA: &str = "user-1000@111111110102030405060708090a0b0c-0000000000000002-0000000000000001.journal";
const SB: &str = "system@111111110102030405060708090a0b0c-0000000000000004-0000000000000002.journal";
/// One sequence id: system archives 1-3 and 4-6, a user archive 2-5 spanning
/// both, the active system file 7-9 and an active user file with no entry yet.
fn one_id_tree() -> Tree {
    let dir = private();
    std::fs::write(dir.path().join("machine-id"), format!("{MID}\n")).unwrap();
    let t = Tree { dir };
    let v = t.var();
    std::fs::create_dir_all(&v).unwrap();
    std::fs::create_dir_all(t.dir.path().join("run")).unwrap();
    journal_range(&v.join(SA), 2, 1, 3, 3);
    journal_range(&v.join(UA), 2, 2, 5, 2);
    journal_range(&v.join(SB), 2, 4, 6, 3);
    journal_range(&v.join("system.journal"), 1, 7, 9, 3);
    journal_range(&v.join("user-1000.journal"), 1, 0, 0, 0);
    t
}
fn sorted(names: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    v.sort();
    v
}
fn follows(fake: &Fake) -> Vec<Vec<String>> {
    fake.argv().iter().filter(|a| a.contains("--follow")).map(|a| named_files(a)).collect()
}

#[test]
fn a_catch_up_far_behind_reads_one_stretch_of_archives_at_a_time_and_each_record_once_in_order() {
    // The stand-in ignores `--file` and prints every later record, so a record past a window's
    // end really reaches the reader: it must not be handed out from that helper.
    let fake = Fake::new(&(1..=9).map(srec).collect::<Vec<_>>());
    let state = private();
    let tree = one_id_tree();
    let clock = ManualClock::new(1_000_000);
    let mut h = JournalHelper::new(files_cfg(&fake, state.path(), &tree), "j", Arc::new(clock)).unwrap();
    let mut after = Some(scur(1));
    let (items, gaps, mut counters) = pull(&mut h, &mut after, 8);
    counters.extend(later_counters(&mut h, &after));
    assert!(gaps.is_empty(), "{gaps:?}");
    assert_eq!(items.iter().map(cursor_of).collect::<Vec<_>>(), (2..=9).map(scur).collect::<Vec<_>>());
    assert_eq!(sum(&counters, "journal_files_windowed"), 3, "{counters:?}");
    assert_eq!(sum(&counters, "journal_window_ends"), 3, "{counters:?}");
    assert_eq!(sum(&counters, "journal_files_wide") + sum(&counters, "journal_probe_widened"), 0);
    assert_eq!(
        follows(&fake),
        [
            sorted(&[SA, UA]),
            sorted(&[SA, UA, SB]),
            sorted(&[UA, SB]),
            // Past the last archive tail: the whole narrowed list.
            sorted(&[SB, "system.journal", "user-1000.journal"]),
        ]
    );
    // Each window's continuity probe is over that window's files.
    let probe = fake.argv().into_iter().find(|a| a.contains(&format!("--cursor={}", scur(3)))).unwrap();
    assert_eq!(named_files(&probe), sorted(&[SA, UA, SB]));
}

#[test]
fn a_window_whose_last_record_never_arrives_ends_at_the_next_one_and_the_stream_goes_on_without_a_window() {
    // Entry 5, the user archive's tail, is not delivered by journalctl.
    let fake = Fake::new(&[1, 2, 3, 4, 6, 7, 8, 9].map(srec));
    let state = private();
    let tree = one_id_tree();
    let clock = ManualClock::new(1_000_000);
    let mut h = JournalHelper::new(files_cfg(&fake, state.path(), &tree), "j", Arc::new(clock)).unwrap();
    let mut after = Some(scur(1));
    let (items, gaps, _) = pull(&mut h, &mut after, 7);
    assert!(gaps.is_empty(), "{gaps:?}");
    assert_eq!(items.iter().map(cursor_of).collect::<Vec<_>>(), [2, 3, 4, 6, 7, 8, 9].map(scur));
    // Window to 3; window to 5 ends at 6 after delivering 4; the window from 4 delivers
    // nothing, so the next start is the whole narrowed list.
    assert_eq!(
        follows(&fake),
        [
            sorted(&[SA, UA]),
            sorted(&[SA, UA, SB]),
            sorted(&[UA, SB]),
            sorted(&[UA, SB, "system.journal", "user-1000.journal"]),
        ]
    );
}

#[test]
fn an_idle_window_restarts_without_a_window_after_the_probe_timeout() {
    // journalctl stops after entry 2 although the window runs to 3.
    let fake = Fake::new(&[srec(1), srec(2)]);
    let state = private();
    let tree = one_id_tree();
    let clock = ManualClock::new(1_000_000);
    let mut c = files_cfg(&fake, state.path(), &tree);
    c.first_wait_ms = 150;
    let mut h = JournalHelper::new(c, "j", Arc::new(clock.clone())).unwrap();
    let mut after = Some(scur(1));
    assert_eq!(pull(&mut h, &mut after, 1).0.iter().map(cursor_of).collect::<Vec<_>>(), [scur(2)]);
    assert!(h.read_batch(after.as_deref(), 65536, 64).unwrap().items.is_empty());
    clock.advance(4000);
    assert!(h.read_batch(after.as_deref(), 65536, 64).unwrap().items.is_empty());
    assert_eq!(follows(&fake).len(), 1, "no restart before the probe timeout");
    clock.advance(1000);
    fake.append(&[srec(3), srec(4)]);
    let (items, gaps, _) = pull(&mut h, &mut after, 2);
    assert!(gaps.is_empty(), "{gaps:?}");
    assert_eq!(items.iter().map(cursor_of).collect::<Vec<_>>(), [scur(3), scur(4)]);
    assert_eq!(follows(&fake), [sorted(&[SA, UA]), sorted(&[SA, UA, SB, "system.journal", "user-1000.journal"])]);
}

/// A helper recycled before any cursor was saved starts the next one from the time the old
/// one started (less the overlap, within the look-back), not from now: a record written
/// while one helper is replaced by the next is read, and the start is counted.
#[test]
fn a_recycle_before_any_cursor_reads_from_the_previous_start_not_from_now() {
    let fake = Fake::new(&[]);
    let state = private();
    let t0 = 1_800_000_000_000i64;
    let clock = ManualClock::new(t0);
    let mut c = cfg(&fake, state.path());
    c.initial = Initial::Now;
    c.first_wait_ms = 200;
    let mut h = JournalHelper::new(c, "j", Arc::new(clock.clone())).unwrap();
    let b = h.read_batch(None, 65536, 64).unwrap();
    assert!(b.items.is_empty());
    assert!(fake.argv().last().unwrap().contains("--lines=0"), "{:?}", fake.argv());
    // The helper's lifetime is over; a record is written as it is replaced.
    let t1 = t0 + 10 * 60 * 1000;
    clock.set(t1);
    fake.append(&[rec_at(1, (t1 - 500) * 1000)]);
    let mut after = None;
    let (items, gaps, counters) = pull(&mut h, &mut after, 1);
    assert_eq!(items.len(), 1, "{:?}", fake.argv());
    assert!(gaps.is_empty());
    let follow = fake.argv().into_iter().rfind(|a| a.contains("--follow")).unwrap();
    assert!(follow.contains(&format!("--since=@{}", (t0 - 60_000) / 1000)) && follow.contains("--lines=all"), "{follow}");
    // Counters made while a batch is built travel with the next one.
    let mut counters = counters;
    counters.extend(h.read_batch(after.as_deref(), 65536, 64).unwrap().counters);
    assert_eq!(counters.iter().filter(|(k, _)| *k == "journal_helper_recycle_since").count(), 1, "{counters:?}");
    // Once a cursor exists, a recycle resumes from it as before.
    clock.set(t1 + 10 * 60 * 1000);
    let before = fake.argv().len();
    let _ = pull(&mut h, &mut after, 0);
    let _ = h.read_batch(after.as_deref(), 65536, 64).unwrap();
    let later: Vec<String> = fake.argv().into_iter().skip(before).collect();
    assert!(later.iter().any(|a| a.contains("--cursor-file=")) && !later.iter().any(|a| a.contains("--since=")), "{later:?}");
}
