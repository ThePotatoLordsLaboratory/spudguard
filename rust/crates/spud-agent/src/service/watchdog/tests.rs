use super::*;
use crate::{
    error::reject,
    service::watched_tick,
    state,
    supervisor::{Cancellation, Config, Supervisor, Tick},
    worker::{UploadAttempt, Worker, WorkerClock},
};
use std::{
    collections::BTreeSet,
    os::unix::fs::PermissionsExt,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    time::{Duration, Instant},
};

const START: i64 = 1_000_000;

/// A real supervisor of one tailed file, and the service's own turn on a clock the test moves.
struct Rig {
    dir: tempfile::TempDir,
    data: tempfile::TempDir,
    s: Supervisor,
    worker: Option<Worker>,
    time: Arc<AtomicI64>,
    clock: WorkerClock,
    busy: (u32, u32),
    watchdog: Watchdog,
}
impl Rig {
    fn new(uplink: Option<Box<dyn UploadAttempt>>) -> Self {
        let (dir, data) = (state::testutil::tmpdir(), state::testutil::tmpdir());
        let input = data.path().join("fixture.log");
        std::fs::write(&input, b"").unwrap();
        std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut config: Config = toml::from_str(&format!(
            "state_dir={:?}\ndevice='{}'\npolicy_digest='{}'\nepoch=1\n\
             [[sources]]\nid='Système journal'\nkind='tail'\npath={input:?}\nexpected_uid={}\nfrom_start=true\n",
            dir.path(),
            "01".repeat(32),
            "02".repeat(32),
            spud_store::fs::current_uid(),
        ))
        .unwrap();
        config.config_sha256 = "03".repeat(32);
        let s = Supervisor::open(config, START, Default::default()).unwrap();
        // A locked database answers at once instead of after three seconds.
        s.db().busy_timeout(Duration::from_millis(1)).unwrap();
        let worker = uplink.map(|u| Worker::start(Boxed(u), dir.path().into()).unwrap());
        let time = Arc::new(AtomicI64::new(START));
        let watchdog = Watchdog::new(s.source_ids(), worker.is_some(), s.tick_ms(), START).unwrap();
        let clock = WorkerClock::manual(time.clone());
        Rig { dir, data, s, worker, time, clock, busy: (0, 0), watchdog }
    }

    /// One turn of the loop, `ms` after the last: whether it pings.
    fn turn(&mut self, ms: i64) -> bool {
        self.time.fetch_add(ms, Ordering::Relaxed);
        let cancel = Cancellation::default();
        let (busy_turns, busy_ticks) = (&mut self.busy.0, &mut self.busy.1);
        let worker = self.worker.as_mut();
        watched_tick(&mut self.s, worker, &self.clock, &cancel, busy_turns, busy_ticks, &mut self.watchdog).unwrap()
    }

    /// Wait (in real time) until the uplink's attempt is taken back.
    fn settle(&mut self) {
        let limit = Instant::now() + Duration::from_secs(10);
        while self.worker.as_ref().unwrap().in_flight() {
            assert!(Instant::now() < limit, "the attempt did not end");
            std::thread::sleep(Duration::from_millis(1));
            self.turn(0);
        }
    }

    fn counter(&self, name: &str) -> u64 {
        state::counter(self.s.db(), name).unwrap()
    }
}

struct Boxed(Box<dyn UploadAttempt>);
impl UploadAttempt for Boxed {
    fn attempt(&mut self, now: i64, cancel: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
        self.0.attempt(now, cancel)
    }
    fn batch_wait_ms(&self) -> Option<i64> {
        self.0.batch_wait_ms()
    }
}
/// A manager that is down: every attempt ends, and fails.
struct Down;
impl UploadAttempt for Down {
    fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
        Err(reject("connect_refused"))
    }
}
/// Attempts only when a full batch waits, so nearly always has nothing in hand.
struct Quiet;
impl UploadAttempt for Quiet {
    fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
        Ok(0)
    }
    fn batch_wait_ms(&self) -> Option<i64> {
        Some(i64::MAX)
    }
}
/// An attempt that does not come back until it is let go (or the worker is stopped).
struct Hung(Arc<AtomicBool>);
impl UploadAttempt for Hung {
    fn attempt(&mut self, _: i64, cancel: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
        while !self.0.load(Ordering::Relaxed) && !cancel.is_cancelled() {
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(0)
    }
}

fn completed(sources: &[SourceTurn], uplink: UplinkTurn) -> Turn {
    Turn { collected: Some(Tick { completed: true, sources: sources.to_vec(), ..Default::default() }), uplink }
}

#[test]
fn an_active_sensor_pings_every_turn() {
    let mut r = Rig::new(None);
    let path = r.data.path().join("fixture.log");
    for n in 0..60 {
        use std::io::Write;
        writeln!(std::fs::OpenOptions::new().append(true).open(&path).unwrap(), "line {n}").unwrap();
        assert!(r.turn(1000), "turn {n}");
    }
    let lines: i64 =
        r.s.db().query_row("SELECT count(*) FROM spool WHERE source='tail'", [], |row| row.get(0)).unwrap();
    assert_eq!(lines, 60);
    assert_eq!(r.counter("service_watchdog_stalls"), 0);
}

#[test]
fn a_quiet_sensor_pings_every_turn_for_hours() {
    let mut r = Rig::new(Some(Box::new(Quiet)));
    // Two hours: every second for a while, then at the slowest a turn can be configured.
    for n in 0..120 {
        assert!(r.turn(1000), "turn {n}");
        r.settle();
    }
    for n in 0..120 {
        assert!(r.turn(60_000), "slow turn {n}");
        r.settle();
    }
    assert_eq!(r.counter("service_watchdog_stalls"), 0);
}

#[test]
fn a_turn_slower_than_every_window_pings_when_it_ends() {
    let mut r = Rig::new(Some(Box::new(Quiet)));
    assert!(r.turn(1000));
    assert!(r.turn(i64::try_from(SOURCE_STALL_MS).unwrap() * 2));
}

#[test]
fn a_manager_that_is_down_never_withholds_the_ping() {
    let mut r = Rig::new(Some(Box::new(Down)));
    for n in 0..400 {
        assert!(r.turn(5000), "turn {n}");
        r.settle();
    }
    assert!(r.worker.as_ref().unwrap().completions() > 20);
    assert!(r.counter("uplink_attempt_failures") > 20);
    assert_eq!(r.counter("service_watchdog_stalls"), 0);
}

#[test]
fn busy_turns_past_the_window_withhold_the_ping_until_a_turn_completes() {
    let mut r = Rig::new(None);
    assert!(r.turn(1000));
    let mut other = state::open_state(r.dir.path(), START).unwrap();
    let lock = other.immediate().unwrap();
    // Far enough apart that every turn has its clock mark to save: each meets the lock.
    for n in 1..=2 {
        assert!(r.turn(12_000), "busy turn {n} is within the window");
        assert_eq!(r.busy.0, n);
    }
    for n in 3..=5 {
        assert!(!r.turn(12_000), "busy turn {n}");
        assert_eq!(r.busy.0, n);
    }
    drop(lock);
    assert!(r.turn(12_000));
    assert_eq!(r.busy.0, 0);
    // The stall is kept, whether or not the database would take the count then.
    let h = r.watchdog.tracker.beat(at(r.clock.now())).unwrap();
    let turns = h.streams.iter().find(|s| s.id.as_str() == TURNS).unwrap();
    assert_eq!(turns.gaps.get(crate::liveness::GapCode::WatchdogStalled).count, 1);
}

#[test]
fn turns_too_early_to_run_prove_nothing() {
    let mut r = Rig::new(None);
    assert!(r.turn(1000));
    // Such a turn is an Ok of the supervisor's that did nothing.
    let early = r.s.tick(r.clock.now() + 1, &Cancellation::default()).unwrap();
    assert!(!early.completed && early.sources.is_empty());
    let mut spins = 0;
    let w = &mut r.watchdog;
    let idle = Turn { collected: Some(Tick::default()), uplink: UplinkTurn::None };
    let mut now = r.clock.now();
    while w.ask(now) == Ping::Send {
        now += 500;
        w.note(&idle, now).unwrap();
        spins += 1;
    }
    assert_eq!(spins, TURN_STALL_MS / 500 + 1);
}

#[test]
fn a_hung_uplink_withholds_the_ping_while_collection_goes_on() {
    let release = Arc::new(AtomicBool::new(false));
    let mut r = Rig::new(Some(Box::new(Hung(release.clone()))));
    let handed = r.clock.now() + 1000;
    assert!(r.turn(1000));
    assert!(r.worker.as_ref().unwrap().in_flight());
    let mut withheld = 0;
    for n in 0..40 {
        let ping = r.turn(5000);
        let silent = u64::try_from(r.clock.now() - handed).unwrap();
        assert_eq!(ping, silent <= UPLINK_STALL_MS, "turn {n}, silent for {silent} ms");
        withheld += u32::from(!ping);
        // The collectors' turns went on all the while.
        assert_eq!(r.watchdog.turns, n + 2);
    }
    assert!(withheld > 10);
    assert_eq!(r.watchdog.tracker.watchdog_may_ping(at(r.clock.now())), WatchdogDecision::Stalled {
        stalled_streams: vec![Label::new(UPLINK).unwrap()]
    });
    // Said and counted once an episode, not once a turn.
    assert_eq!(r.counter("service_watchdog_stalls"), 1);
    // It comes back: so does the ping.
    release.store(true, Ordering::Relaxed);
    r.settle();
    assert!(r.turn(1000));
    assert_eq!(r.counter("service_watchdog_stalls"), 1);
}

#[test]
fn an_uplink_turn_that_could_not_look_is_no_proof_and_an_old_count_no_progress() {
    let mut w = Watchdog::new(["a"].into_iter(), true, 1000, 0).unwrap();
    let quiet = [SourceTurn::Quiet];
    let limit = i64::try_from(UPLINK_STALL_MS).unwrap();
    w.note(&completed(&quiet, UplinkTurn::Completed(1)), 1000).unwrap();
    for uplink in [UplinkTurn::Waiting, UplinkTurn::Completed(1), UplinkTurn::None] {
        w.note(&completed(&quiet, uplink), 1000 + limit).unwrap();
        assert_eq!(w.ask(1000 + limit), Ping::Send);
    }
    w.note(&completed(&quiet, UplinkTurn::Waiting), 1001 + limit).unwrap();
    assert_eq!(w.ask(1001 + limit), Ping::Withhold { began: true });
    assert_eq!(w.ask(1001 + limit), Ping::Withhold { began: false });
    w.note(&completed(&quiet, UplinkTurn::Completed(2)), 1002 + limit).unwrap();
    assert_eq!(w.ask(1002 + limit), Ping::Send);
}

#[test]
fn a_source_never_reached_withholds_the_ping_though_the_others_are_read() {
    let mut w = Watchdog::new(["a", "b"].into_iter(), false, 60_000, 0).unwrap();
    let mut now = 0;
    for _ in 0..10 {
        now += 60_000;
        w.note(&completed(&[SourceTurn::Progress, SourceTurn::Unreached], UplinkTurn::None), now).unwrap();
        assert_eq!(w.ask(now), Ping::Send);
    }
    now += 60_000;
    w.note(&completed(&[SourceTurn::Progress, SourceTurn::Unreached], UplinkTurn::None), now).unwrap();
    assert_eq!(w.ask(now), Ping::Withhold { began: true });
    now += 1;
    w.note(&completed(&[SourceTurn::Quiet, SourceTurn::Quiet], UplinkTurn::None), now).unwrap();
    assert_eq!(w.ask(now), Ping::Send);
}

#[test]
fn sources_served_one_a_turn_at_the_slowest_pace_are_never_late() {
    // Sixteen sources (of the kind served at most one a turn), a turn a minute.
    let ids: Vec<String> = (0..MAX_SOURCES).map(|n| format!("audit {n}")).collect();
    let mut w = Watchdog::new(ids.iter().map(String::as_str), true, 60_000, 0).unwrap();
    for n in 1..200 {
        let now = i64::try_from(n).unwrap() * 60_000;
        let reached = |i| if i == n % MAX_SOURCES { SourceTurn::Progress } else { SourceTurn::Unreached };
        let sources: Vec<SourceTurn> = (0..MAX_SOURCES).map(reached).collect();
        w.note(&completed(&sources, UplinkTurn::Idle), now).unwrap();
        assert_eq!(w.ask(now), Ping::Send, "turn {n}");
    }
}

#[test]
fn every_source_id_has_one_label_of_its_own() {
    let accents = "é".repeat(48);
    let mut ids: Vec<String> = [
        "journal", "Journal", "système journal", "syste\u{300}me journal", "systeme journal", "a b", "a+20b", "a+b", "a_b",
        "a b ", " a b", "uplink", "turns", "source:uplink", "source-sha256:00", "日本語", "🥔", "+", "%", "/var/log",
        "a\u{80}b",
    ]
    .map(String::from)
    .to_vec();
    ids.extend([accents.clone(), format!("{}e", "é".repeat(47)), "x".repeat(48), "/".repeat(48), "🥔".repeat(48)]);
    let mut labels = BTreeSet::new();
    for id in &ids {
        // What a configuration allows as an id.
        spud_proto::types::text::label(id, 48).unwrap();
        let label = stream_label(id).unwrap();
        assert_eq!(stream_label(id).unwrap(), label, "{id:?}");
        assert!(labels.insert(label.as_str().to_owned()), "{id:?} shares {label:?}");
    }
    assert!(!labels.contains(UPLINK) && !labels.contains(TURNS));
    let text = |id: &str| stream_label(id).unwrap().as_str().to_owned();
    assert_eq!(text("journal"), "source:journal");
    assert_eq!(text("uplink"), "source:uplink");
    assert_eq!(text("système journal"), "source:syst+c3+a8me+20journal");
    assert_eq!(text("a+b"), "source:a+2bb");
    assert!(text(&accents).starts_with("source-sha256:"));
    assert_eq!(text(&accents).len(), 64);
    // All of them enroll, up to as many as a configuration has.
    for some in ids.chunks(MAX_SOURCES) {
        let mut w = Watchdog::new(some.iter().map(String::as_str), true, 1000, 0).unwrap();
        assert_eq!(w.tracker.stream_count(), some.len() + 2);
        assert_eq!(w.ask(0), Ping::Send);
    }
}
