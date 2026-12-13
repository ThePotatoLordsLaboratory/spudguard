//! Stage A3 drills 2 to 4, offline: the applier's whole run ([`run_spool`] with the real spool,
//! the real single-use journal and the real day caps, reopened for every run as the program
//! does) against a pretend kernel. Nothing here runs nft or touches a firewall.
//!
//! - Drill 2: a crash or restart at every step, and what the next run makes of it.
//! - Drill 3: clocks that step, requests that arrive late, and requests that arrive twice.
//! - Drill 4: addresses that must never be blocked, and a table that is not the one we made.
//!
//! In-crate because a run's custody can be given to the test's own user only here
//! ([`Custody::for_test`]); production has root's only.

use super::*;
use crate::journal::NonceJournal;
use ed25519_dalek::SigningKey;
use spud_proto::types::{CaseId, ManifestId};
use spud_response::auto::ActionClass;
use spud_response::auto::standing::{StandingAction, StandingManifest};
use std::cell::Cell;
use std::os::unix::fs::PermissionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::rc::Rc;

const MACHINE: &str = "drill-guest.example.test";
/// 08:00 UTC, so a few hours either way stay in one day.
const T0: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
const DRILL: Ipv4Addr = Ipv4Addr::new(8, 8, 4, 4);
const SECOND: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 2);

// ---- The pretend machine ----

/// The wall clock and the one the kernel times elements with. Only the wall clock steps.
#[derive(Clone)]
struct Clocks(Rc<Cell<(i64, i64)>>);

impl Clocks {
    fn mono(&self) -> i64 {
        self.0.get().0
    }
    fn wall(&self) -> i64 {
        let (mono, offset) = self.0.get();
        mono.saturating_add(offset)
    }
    fn pass(&self, seconds: i64) {
        let (mono, offset) = self.0.get();
        self.0.set((mono + seconds, offset));
    }
    fn step(&self, seconds: i64) {
        let (mono, offset) = self.0.get();
        self.0.set((mono, offset.saturating_add(seconds)));
    }
}

/// Ends the run as a power cut would: nothing after it in the run happens.
#[derive(Clone)]
struct Fuse(Rc<Cell<Option<usize>>>);

struct PowerCut;

impl Fuse {
    fn tick(&self) {
        match self.0.get() {
            // Not `panic!`: no message, no hook.
            Some(0) => {
                self.0.set(None);
                resume_unwind(Box::new(PowerCut));
            }
            Some(n) => self.0.set(Some(n - 1)),
            None => {}
        }
    }
}

type Drift = fn(&mut Vec<String>);

/// The kernel's side: our table, its elements and their own timeouts. Outlives every run.
struct Kernel {
    clocks: Clocks,
    fuse: Fuse,
    present: bool,
    /// Address, timeout, and when it ends on the kernel's clock.
    elements: Vec<(Ipv4Addr, u64, i64)>,
    /// Every list command and script, in order.
    calls: usize,
    scripts: Vec<String>,
    /// Elements the kernel ever took, with the timeout each came with.
    adds: Vec<(Ipv4Addr, u64)>,
    /// Seconds each command takes.
    slow: i64,
    /// Step the wall clock at the first command.
    step_once: i64,
    /// nft's error after the kernel took an add.
    add_error: Option<&'static str>,
    fail_deletes: bool,
    /// Another program's element, added at the same moment as ours.
    beside: Option<Ipv4Addr>,
    /// What to change in the listing (items: metainfo, table, chain, set, rule).
    drift: Option<Drift>,
    /// Only once an element of ours has been added.
    drift_after_add: bool,
    /// The raw listing instead.
    garbage: Option<&'static str>,
}

impl Kernel {
    fn sweep(&mut self) {
        let now = self.clocks.mono();
        self.elements.retain(|(_, _, ends)| *ends > now);
    }

    fn listing(&self) -> String {
        let elems: Vec<String> = self
            .elements
            .iter()
            .map(|(a, t, ends)| {
                let left = ends - self.clocks.mono();
                // nft omits an element's timeout when it equals the set's default.
                let own = if *t == 900 { String::new() } else { format!(r#""timeout":{t},"#) };
                format!(r#"{{"elem":{{"val":"{a}",{own}"expires":{left}}}}}"#)
            })
            .collect();
        let elem = if elems.is_empty() { String::new() } else { format!(r#","elem":[{}]"#, elems.join(",")) };
        let mut items = vec![
            r#"{"metainfo":{"version":"1.1.7","release_name":"x","json_schema_version":1}}"#.to_owned(),
            r#"{"table":{"family":"inet","name":"spudguard_block","handle":1}}"#.to_owned(),
            r#"{"chain":{"family":"inet","table":"spudguard_block","name":"input","handle":2,"type":"filter","hook":"input","prio":-10,"policy":"accept"}}"#.to_owned(),
            format!(r#"{{"set":{{"family":"inet","name":"v4","table":"spudguard_block","type":"ipv4_addr","handle":1,"size":64,"flags":["timeout"],"timeout":900{elem}}}}}"#),
            r#"{"rule":{"family":"inet","table":"spudguard_block","chain":"input","handle":3,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@v4"}},{"counter":{"packets":0,"bytes":0}},{"drop":null}]}}"#.to_owned(),
        ];
        if let Some(d) = self.drift
            && (!self.drift_after_add || !self.adds.is_empty())
        {
            d(&mut items);
        }
        format!(r#"{{"nftables":[{}]}}"#, items.join(","))
    }

    fn change(&mut self, text: &str) -> Result<(), Rejected> {
        // Whatever happens, only our own table is ever named, one whole line at a time.
        for line in text.lines() {
            assert!(line.contains(" inet spudguard_block"), "{line}");
            assert!(["create table ", "add ", "delete element "].iter().any(|v| line.starts_with(v)), "{line}");
        }
        if text.starts_with("create table") {
            if self.present {
                return Err(Rejected::new("process_failed"));
            }
            self.present = true;
        } else if let Some(rest) = text.strip_prefix("add element inet spudguard_block v4 { ") {
            let (a, t) = rest.trim_end_matches("s }\n").split_once(" timeout ").unwrap();
            let (a, t): (Ipv4Addr, u64) = (a.parse().unwrap(), t.parse().unwrap());
            let ends = self.clocks.mono() + t as i64;
            self.elements.push((a, t, ends));
            self.adds.push((a, t));
            if let Some(b) = self.beside.take() {
                self.elements.push((b, 900, self.clocks.mono() + 900));
            }
            if let Some(code) = self.add_error {
                return Err(Rejected::new(code));
            }
        } else {
            let a: Ipv4Addr =
                text.strip_prefix("delete element inet spudguard_block v4 { ").unwrap().trim_end_matches(" }\n").parse().unwrap();
            let before = self.elements.len();
            if !self.fail_deletes {
                self.elements.retain(|(x, _, _)| *x != a);
            }
            if self.elements.len() == before {
                return Err(Rejected::new("process_failed"));
            }
        }
        Ok(())
    }
}

impl CommandBackend for Kernel {
    fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
        validate_spec(spec)?;
        self.fuse.tick();
        self.calls += 1;
        self.clocks.pass(self.slow);
        self.clocks.step(std::mem::take(&mut self.step_once));
        self.sweep();
        let argv: Vec<&str> = spec.argv.iter().map(String::as_str).collect();
        let out = if argv == ARGV_TABLES {
            let ours = if self.present { r#",{"table":{"family":"inet","name":"spudguard_block","handle":1}}"# } else { "" };
            Ok(format!(r#"{{"nftables":[{{"table":{{"family":"ip","name":"someone_else","handle":9}}}}{ours}]}}"#).into_bytes())
        } else if argv == ARGV_TABLE {
            match (self.present, self.garbage) {
                (true, Some(g)) => Ok(g.as_bytes().to_vec()),
                (true, None) => Ok(self.listing().into_bytes()),
                _ => Err(Rejected::new("process_failed")),
            }
        } else {
            let text = String::from_utf8(spec.stdin.clone()).unwrap();
            self.scripts.push(text.clone());
            self.change(&text).map(|()| Vec::new())
        };
        self.fuse.tick();
        out
    }
}

/// The real journal, with a power cut possible on either side of the write.
struct Journal(NonceJournal, Fuse);

impl NonceLedger for Journal {
    fn consume(&mut self, id: ManifestId, digest: &Sha256Hex) -> Result<(), Rejected> {
        self.1.tick();
        let r = self.0.consume(id, digest);
        self.1.tick();
        r
    }
}

fn me() -> Custody {
    Custody::for_test(nix::unistd::geteuid().as_raw(), nix::unistd::getegid().as_raw())
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}

struct World {
    dir: tempfile::TempDir,
    clocks: Clocks,
    fuse: Fuse,
    kernel: Kernel,
    never: SiteAddresses,
    /// `None`: ask the marker, as production does.
    trusted: Option<bool>,
}

impl World {
    fn new() -> Self {
        spud_response::denylist::enable_test_site();
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        for (name, mode) in [("spool", 0o700), ("nonces", 0o700), ("caps", 0o700), ("timesync", 0o755)] {
            let d = dir.path().join(name);
            std::fs::create_dir(&d).unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let clocks = Clocks(Rc::new(Cell::new((1_000, T0 - 1_000))));
        let fuse = Fuse(Rc::new(Cell::new(None)));
        let kernel = Kernel {
            clocks: clocks.clone(),
            fuse: fuse.clone(),
            present: false,
            elements: Vec::new(),
            calls: 0,
            scripts: Vec::new(),
            adds: Vec::new(),
            slow: 0,
            step_once: 0,
            add_error: None,
            fail_deletes: false,
            beside: None,
            drift: None,
            drift_after_add: false,
            garbage: None,
        };
        let w = World { dir, clocks, fuse, kernel, never: SiteAddresses::empty_supplied(), trusted: None };
        w.sync();
        w
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The time service sets the marker to the wall clock as it is now.
    fn sync(&self) {
        let marker = self.path("timesync").join("synchronized");
        std::fs::write(&marker, b"").unwrap();
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644)).unwrap();
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::try_from(self.clocks.wall()).unwrap());
        std::fs::File::options().write(true).open(marker).unwrap().set_modified(at).unwrap();
    }

    /// Move the wall clock, with the time service agreeing.
    fn step_synced(&self, seconds: i64) {
        self.clocks.step(seconds);
        self.sync();
    }

    fn put(&self, name: &str, line: &str) {
        let p = self.path("spool").join(name);
        std::fs::write(&p, line).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// A correctly signed order, `age` seconds old.
    fn order(&self, addr: &str, seconds: u32, age: i64) -> String {
        order_at(addr, seconds, self.clocks.wall() - age).unwrap()
    }

    fn caps(&self) -> (u32, u32) {
        DayCaps::open(&self.path("caps"), &me()).unwrap().count(self.clocks.wall().div_euclid(DAY))
    }

    /// One start of the program, from opening its state to its exit. `Err` when the power went.
    fn start(&mut self) -> Result<Vec<Outcome>, PowerCut> {
        let mut keys = StandingKeyring::new();
        keys.pin("drill-1", key().verifying_key(), &[]).unwrap();
        let started = self.clocks.wall();
        let mut journal = Journal(NonceJournal::open(&self.path("nonces")).unwrap(), self.fuse.clone());
        let caps = DayCaps::open(&self.path("caps"), &me()).unwrap();
        caps.prune(started.div_euclid(DAY)).unwrap();
        let owners = MarkerOwners { root: nix::unistd::geteuid().as_raw(), timesync: None };
        let time_trusted =
            self.trusted.unwrap_or_else(|| timesync_marker_trusted(&self.path("timesync"), owners, started).is_ok());
        let clocks = self.clocks.clone();
        let mut ctx = Context {
            machine: MACHINE,
            switch: Switch::On,
            keys: &keys,
            time_trusted,
            never: &self.never,
            state: Ok(BlockState { started, clock: Box::new(move || Ok(clocks.wall())), nonces: &mut journal, caps: &caps }),
        };
        let spool = self.dir.path().join("spool");
        let kernel = &mut self.kernel;
        match catch_unwind(AssertUnwindSafe(|| run_spool(&spool, &me(), &mut ctx, kernel, &mut |_| {}))) {
            Ok(r) => Ok(r.unwrap()),
            Err(p) if p.is::<PowerCut>() => Err(PowerCut),
            Err(p) => resume_unwind(p),
        }
    }

    fn results(&mut self) -> Vec<&'static str> {
        let Ok(out) = self.start() else { panic!("no power cut was set") };
        self.kernel.sweep();
        out.iter().map(|o| o.result).collect()
    }

    /// Deliver one fresh order for `addr` and run.
    fn block(&mut self, addr: Ipv4Addr, seconds: u32) -> &'static str {
        self.put("one.req", &self.order(&addr.to_string(), seconds, 0));
        let r = self.results();
        assert_eq!(r.len(), 1, "{r:?}");
        r[0]
    }

    fn in_force(&mut self) -> Vec<Ipv4Addr> {
        self.kernel.sweep();
        self.kernel.elements.iter().map(|e| e.0).collect()
    }
}

fn order_at(addr: &str, seconds: u32, signed_at: i64) -> Option<String> {
    let m = StandingManifest {
        schema: standing::SCHEMA.into(),
        manifest_id: ManifestId::new_v4(),
        class: ActionClass::BlockAddress.code().into(),
        request_id: "drill-01-s1".into(),
        case_id: CaseId::new_v4(),
        evidence_digest: Sha256Hex::zero(),
        record_digest: Sha256Hex::zero(),
        action: StandingAction::BlockAddress { machine: MACHINE.into(), address: addr.into(), seconds },
        signed_at,
        not_after: signed_at.checked_add(90)?,
    };
    Some(block_line(&m.canonical_bytes().ok()?, &m.sign(&key(), "drill-1").ok()?))
}

// ---- Drill 2: a crash or restart mid-block ----

#[test]
fn drill_2_a_power_cut_at_every_step_never_blocks_twice_and_keeps_the_day_cap() {
    let (mut cuts, mut saw_lost_charge, mut saw_in_force) = (0, false, false);
    loop {
        let mut w = World::new();
        let line = w.order(&DRILL.to_string(), 900, 0);
        w.put("a.req", &line);
        w.fuse.0.set(Some(cuts));
        let Err(PowerCut) = w.start() else {
            assert_eq!(w.in_force(), [DRILL], "the uncut run applies the block");
            break;
        };
        let charged = w.caps() == (1, 1);
        let in_force = !w.in_force().is_empty();
        assert!(charged || !in_force, "cut {cuts}: in force but not charged");
        saw_lost_charge |= charged && !in_force;
        saw_in_force |= in_force;

        // The next start finds the order again (a writer that retries) and a fresh one beside it.
        w.clocks.pass(1);
        w.put("b.req", &line);
        w.put("c.req", &w.order(&SECOND.to_string(), 900, 0));
        let after = w.results();
        if charged {
            assert!(!after.contains(&"applied"), "cut {cuts}: {after:?}");
        }
        assert!(w.in_force().len() <= 1, "cut {cuts}");
        assert!(w.kernel.adds.len() <= 1, "cut {cuts}: {:?}", w.kernel.adds);

        // Whatever is in force ends by itself; the rest of the day stays closed.
        w.clocks.pass(900);
        assert!(w.in_force().is_empty(), "cut {cuts}");
        for _ in 0..3 {
            w.sync();
            assert_eq!(w.block(SECOND, 900), "block_daily_limit", "cut {cuts}");
        }
        assert!(w.kernel.adds.len() <= 1, "cut {cuts}");
        // And the next day opens again.
        w.clocks.pass(DAY);
        w.sync();
        assert_eq!(w.block(SECOND, 600), "applied", "cut {cuts}");
        cuts += 1;
    }
    assert!(cuts >= 12, "only {cuts} places to cut the power");
    assert!(saw_lost_charge && saw_in_force, "the cuts must fall on both sides of the add");
}

#[test]
fn drill_2_a_restart_mid_block_reads_the_kernel_and_an_unblock_still_works() {
    let mut w = World::new();
    assert_eq!(w.block(DRILL, 900), "applied");
    // Restarts with nothing to do change nothing.
    let scripts = w.kernel.scripts.len();
    for _ in 0..3 {
        w.clocks.pass(10);
        assert!(w.results().is_empty());
    }
    assert_eq!(w.kernel.scripts.len(), scripts);
    // In force: no second block, of the same address or another.
    assert_eq!(w.block(DRILL, 900), "block_already_active");
    assert_eq!(w.block(SECOND, 900), "block_already_active");
    assert_eq!(w.kernel.elements, [(DRILL, 900, 1_900)], "never renewed");
    // Unblock, then nothing more today.
    w.put("u.req", &unblock_line(DRILL));
    assert_eq!(w.results(), ["removed"]);
    assert_eq!(w.block(DRILL, 900), "block_daily_limit");
    assert!(w.in_force().is_empty());
}

#[test]
fn drill_2_a_block_that_ends_while_the_applier_is_down_is_simply_over() {
    let mut w = World::new();
    assert_eq!(w.block(DRILL, 60), "applied");
    w.clocks.pass(59);
    assert_eq!(w.in_force(), [DRILL]);
    w.clocks.pass(1);
    assert!(w.in_force().is_empty());
    w.put("u.req", &unblock_line(DRILL));
    assert_eq!(w.results(), ["already_gone"]);
    assert_eq!(w.block(DRILL, 60), "block_daily_limit");
    assert_eq!(w.kernel.adds.len(), 1);
}

#[test]
fn drill_2_a_reboot_empties_the_firewall_but_not_the_day_cap() {
    let mut w = World::new();
    assert_eq!(w.block(DRILL, 900), "applied");
    w.kernel.present = false;
    w.kernel.elements.clear();
    let scripts = w.kernel.scripts.len();
    assert_eq!(w.block(DRILL, 900), "block_daily_limit");
    // A refused block changes nothing at all: it does not even put the empty table back.
    assert_eq!(w.kernel.scripts.len(), scripts, "{:?}", w.kernel.scripts);
    assert!(!w.kernel.present);
    w.put("u.req", &unblock_line(DRILL));
    assert_eq!(w.results(), ["already_gone"]);
}

#[test]
fn drill_2_an_add_nft_could_not_answer_for_is_taken_out_again() {
    // nft is killed for taking too long after the kernel took the element.
    for code in ["process_timeout", "process_io", "process_failed"] {
        let mut w = World::new();
        w.kernel.add_error = Some(code);
        assert_eq!(w.block(DRILL, 900), code);
        assert_eq!(w.kernel.adds.len(), 1, "the kernel did take it");
        assert!(w.in_force().is_empty(), "{code}: refused, so not in force");
        assert_eq!(w.caps(), (1, 1), "charged all the same");
        w.kernel.add_error = None;
        assert_eq!(w.block(DRILL, 900), "block_daily_limit");
    }
    // It cannot be taken out either: that is said, and the kernel still ends it.
    let mut w = World::new();
    w.kernel.add_error = Some("process_timeout");
    w.kernel.fail_deletes = true;
    assert_eq!(w.block(DRILL, 300), MAY_BE_IN_FORCE);
    assert_eq!(w.in_force(), [DRILL]);
    w.clocks.pass(300);
    assert!(w.in_force().is_empty());
}

// ---- Drill 3: clocks, replays and collisions ----

#[test]
fn drill_3_an_order_is_good_once_however_often_it_arrives() {
    let mut w = World::new();
    let line = w.order(&DRILL.to_string(), 900, 0);
    // Twice in one run.
    w.put("a.req", &line);
    w.put("b.req", &line);
    assert_eq!(w.results(), ["applied", "manifest_replayed"]);
    // Again after a restart, after the block is undone, after it ended, and after the clock is
    // put back to the moment it was signed.
    w.put("a.req", &line);
    w.put("u.req", &unblock_line(DRILL));
    assert_eq!(w.results(), ["removed", "manifest_replayed"]);
    w.clocks.pass(1_000);
    w.step_synced(-1_000);
    w.put("a.req", &line);
    assert_eq!(w.results(), ["manifest_replayed"]);
    // A refused order is used up too.
    let mut w = World::new();
    w.never.gateways = Some(vec![DRILL]);
    let line = w.order(&DRILL.to_string(), 900, 0);
    w.put("a.req", &line);
    assert_eq!(w.results(), ["address_is_gateway"]);
    w.never.gateways = Some(Vec::new());
    w.put("a.req", &line);
    assert_eq!(w.results(), ["manifest_replayed"]);
    assert_eq!(w.kernel.calls, 0);
}

#[test]
fn drill_3_two_orders_for_one_address_block_it_once_and_never_for_longer() {
    let mut w = World::new();
    w.put("a.req", &w.order(&DRILL.to_string(), 60, 0));
    w.put("b.req", &w.order(&DRILL.to_string(), 900, 0));
    assert_eq!(w.results(), ["applied", "block_already_active"]);
    w.clocks.pass(30);
    assert_eq!(w.block(DRILL, 900), "block_already_active");
    w.clocks.pass(30);
    assert!(w.in_force().is_empty(), "the second order did not extend the first");
}

#[test]
fn drill_3_a_late_or_early_order_is_refused() {
    for (age, result) in [
        (0, "applied"),
        (89, "applied"),
        (90, "standing_expired_or_early"),
        (3_600, "standing_expired_or_early"),
        (-30, "applied"),
        (-31, "standing_expired_or_early"),
    ] {
        let mut w = World::new();
        w.put("a.req", &w.order(&DRILL.to_string(), 900, age));
        assert_eq!(w.results(), [result], "{age} s old");
    }
}

#[test]
fn drill_3_an_order_that_runs_out_while_the_run_is_busy_is_refused() {
    // Two unblocks go first; each lists twice, and nft is slow.
    let busy = |slow: i64, age: i64| {
        let mut w = World::new();
        w.kernel.present = true;
        w.kernel.slow = slow;
        w.put("a.req", &w.order(&DRILL.to_string(), 900, age));
        w.put("u1.req", &unblock_line(SECOND));
        w.put("u2.req", &unblock_line(SECOND));
        let r = w.results();
        assert_eq!(r[..2], ["already_gone", "already_gone"]);
        (r[2], w.kernel.adds.len())
    };
    assert_eq!(busy(0, 80), ("applied", 1));
    // 20 seconds later its 90 seconds are over.
    assert_eq!(busy(5, 80), ("standing_expired_or_early", 0));
    // 40 seconds later it is still good, but the never-list and the sessions are old news.
    assert_eq!(busy(10, 0), ("block_run_too_long", 0));
}

#[test]
fn drill_3_a_clock_that_steps_during_a_run_refuses_the_blocks_left() {
    for (step, result) in
        [(-1, "block_clock_went_back"), (-DAY, "block_clock_went_back"), (DAY, "block_run_too_long"), (31, "block_run_too_long")]
    {
        let mut w = World::new();
        w.kernel.step_once = step;
        // Signed for the moment the clock lands on, so only the step itself stands against it.
        w.put("a.req", &w.order(&DRILL.to_string(), 900, -step));
        w.put("u.req", &unblock_line(SECOND));
        assert_eq!(w.results(), ["already_gone", result], "{step}");
        assert!(w.kernel.adds.is_empty() && w.caps() == (0, 0));
    }
}

#[test]
fn drill_3_the_kernels_clock_ends_a_block_wherever_the_wall_clock_goes() {
    for step in [-30 * DAY, -3_600, 3_600, 30 * DAY] {
        let mut w = World::new();
        assert_eq!(w.block(DRILL, 900), "applied");
        w.step_synced(step);
        // Long "past" its end by the wall clock, or long "before": in force all the same.
        w.clocks.pass(100);
        assert_eq!(w.block(SECOND, 900), "block_already_active", "{step}");
        w.clocks.pass(799);
        assert_eq!(w.in_force(), [DRILL], "{step}");
        w.clocks.pass(1);
        assert!(w.in_force().is_empty(), "{step}");
        assert_eq!(w.kernel.adds.len(), 1);
    }
}

#[test]
fn drill_3_a_clock_jump_and_back_does_not_give_the_day_back() {
    let mut w = World::new();
    assert_eq!(w.block(DRILL, 900), "applied");
    w.clocks.pass(1_000);
    // The clock jumps ten days on, the applier is started (and prunes), and the clock is put right.
    w.step_synced(10 * DAY);
    w.put("u.req", &unblock_line(DRILL));
    assert_eq!(w.results(), ["already_gone"]);
    w.step_synced(-10 * DAY);
    assert_eq!(w.caps(), (1, 1), "still charged");
    assert_eq!(w.block(SECOND, 900), "block_daily_limit");
    assert_eq!(w.kernel.adds.len(), 1);
}

#[test]
fn drill_3_a_day_before_one_already_charged_is_not_a_new_day() {
    for back in [DAY, 2 * DAY, 400 * DAY] {
        let mut w = World::new();
        assert_eq!(w.block(DRILL, 900), "applied");
        w.clocks.pass(900);
        w.step_synced(-back);
        assert_eq!(w.block(DRILL, 900), "block_clock_behind_day_caps", "{back}");
        assert_eq!(w.kernel.adds.len(), 1);
        // Put right, it is the charged day again; a real day later it is a new one.
        w.step_synced(back);
        assert_eq!(w.block(DRILL, 900), "block_daily_limit");
        w.clocks.pass(DAY);
        w.sync();
        assert_eq!(w.block(DRILL, 900), "applied");
    }
}

#[test]
fn drill_3_a_clock_the_time_service_does_not_agree_with_is_not_trusted() {
    for (step, trusted) in [(-300, true), (-301, false), (-DAY, false), (DAY, true), (DAY + 1, false), (30 * DAY, false)] {
        let mut w = World::new();
        w.clocks.step(step);
        assert_eq!(w.block(DRILL, 900), if trusted { "applied" } else { "time_untrusted" }, "{step}");
        assert_eq!(w.kernel.adds.len(), usize::from(trusted));
    }
}

#[test]
fn drill_3_no_clock_reading_makes_the_run_fail_or_a_block_outlast_its_limit() {
    let edges = [i64::MIN, i64::MIN + 1, -DAY, -1, 0, 1, T0, i64::MAX - 90, i64::MAX - 1, i64::MAX];
    for wall in edges {
        for signed in edges {
            let Some(line) = order_at(&DRILL.to_string(), 900, signed) else { continue };
            let mut w = World::new();
            w.trusted = Some(true);
            w.clocks.0.set((0, wall));
            w.put("a.req", &line);
            let r = w.results();
            assert_eq!(r.len(), 1);
            if r == ["applied"] {
                assert!(wall.abs_diff(signed) < 90, "{wall} {signed}");
                assert_eq!(w.kernel.elements, [(DRILL, 900, 900)]);
            }
        }
    }
    // The run's own check, at the ends of the range.
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let caps = DayCaps::open(dir.path(), &me()).unwrap();
    let mut journal = Journal(NonceJournal::open(dir.path()).unwrap(), Fuse(Rc::new(Cell::new(None))));
    let mut read = |started: i64, now: Result<i64, Rejected>| {
        BlockState { started, clock: Box::new(move || now), nonces: &mut journal, caps: &caps }.read_now().map_err(|e| e.code())
    };
    assert_eq!(read(T0, Ok(T0)), Ok(T0));
    assert_eq!(read(T0, Ok(T0 + MAX_RUN_SECONDS)), Ok(T0 + MAX_RUN_SECONDS));
    assert_eq!(read(T0, Ok(T0 + MAX_RUN_SECONDS + 1)), Err("block_run_too_long"));
    assert_eq!(read(T0, Ok(T0 - 1)), Err("block_clock_went_back"));
    assert_eq!(read(i64::MAX, Ok(i64::MIN + 1)), Err("block_run_too_long"));
    assert_eq!(read(i64::MIN, Ok(i64::MAX)), Err("block_run_too_long"));
    assert_eq!(read(T0, Err(Rejected::new("clock_before_epoch"))), Err("clock_before_epoch"));
}

// ---- Drill 4: addresses and a table that drifted ----

/// Every range an automatic block may never touch.
const NEVER: [([u8; 4], u8); 15] = [
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 88, 99, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

fn never_nets() -> Vec<ipnet::Ipv4Net> {
    NEVER.iter().map(|(n, p)| ipnet::Ipv4Net::new(Ipv4Addr::from(*n), *p).unwrap()).collect()
}

#[test]
fn drill_4_every_special_range_is_refused_to_its_edges_and_no_further() {
    let nets = never_nets();
    for net in &nets {
        let (first, last) = (u32::from(net.network()), u32::from(net.broadcast()));
        for a in [first, first + 1, first + (last - first) / 2, last - 1, last] {
            let a = Ipv4Addr::from(a);
            let mut w = World::new();
            w.put("a.req", &w.order(&a.to_string(), 900, 0));
            let Ok(out) = w.start() else { panic!("no power cut was set") };
            assert_eq!(out.len(), 1);
            assert!(out[0].result.starts_with("address_"), "{a}: {}", out[0].result);
            assert_eq!(out[0].address, Some(a), "named in the journal");
            assert_eq!((w.kernel.calls, w.caps()), (0, (0, 0)), "{a}: nothing ran, nothing charged");
        }
        for a in [first.checked_sub(1), last.checked_add(1)].into_iter().flatten().map(Ipv4Addr::from) {
            if !nets.iter().any(|n| n.contains(&a)) {
                assert_eq!(compiled_refusal(a), None, "{a} is outside {net}");
            }
        }
    }
}

#[test]
fn drill_4_an_address_in_any_other_form_is_not_an_address() {
    let mapped = |a: [u8; 4]| Ipv4Addr::from(a).to_ipv6_mapped().to_string();
    let mut forms: Vec<String> = [[127, 0, 0, 1], [10, 0, 0, 1], [100, 64, 0, 1], [169, 254, 0, 1], [8, 8, 4, 4]].map(mapped).to_vec();
    forms.extend(
        [
            "::1", "::", "fe80::1", "fe80::1%eth0", "fd00::1", "ff02::1", "2001:db8::1", "::ffff:7f00:1", "::ffff:a00:1",
            "::ffff:6440:1", "::8.8.4.4", "64:ff9b::8.8.4.4", "127.1", "0x7f.0.0.1", "0177.0.0.1", "2130706433", "8.8.4.04",
            "8.8.4.4/32", "8.8.4.0/24", "8.8.4.4-8.8.4.9", "8.8.4.4,1.1.1.2", "8.8.4.4 ", " 8.8.4.4", "8.8.4.4.", "8.8.4",
            "8.8.4.256", "localhost", "", "\u{ff18}.8.4.4", "8.8.4.4 }\nflush ruleset\n",
        ]
        .map(str::to_owned),
    );
    for f in &forms {
        let mut w = World::new();
        w.put("a.req", &w.order(f, 900, 0));
        assert_eq!(w.results(), ["standing_address_invalid"], "{f:?}");
        w.put("u.req", &format!("{REQUEST_SCHEMA} unblock {f}\n"));
        assert_eq!(w.results(), ["request_invalid"], "{f:?}");
        assert_eq!((w.kernel.calls, w.caps()), (0, (0, 0)), "{f:?}");
        // Nor could the runner be made to run it.
        for script in [format!("add element inet spudguard_block v4 {{ {f} timeout 900s }}\n"), format!("delete element inet spudguard_block v4 {{ {f} }}\n")] {
            assert!(!script_allowed(script.as_bytes()), "{script:?}");
        }
    }
}

#[test]
fn drill_4_every_protected_list_is_honoured_before_anything_runs() {
    const ROUTE: &str = "Iface\tDestination\tGateway \tFlags\neth0\t00000000\t00000000\t0001\n";
    const LISTS: [&str; 8] =
        ["gateway", "name_server", "time_source", "notification_route", "management", "approved_machine", "site_network", "owner_session"];
    let file = |with: Option<&str>| -> String {
        LISTS
            .iter()
            .map(|l| match with == Some(*l) {
                true if matches!(*l, "management" | "site_network") => format!("{l} 8.8.4.0/24\n"),
                true => format!("{l} {DRILL}\n"),
                false => format!("{l} none\n"),
            })
            .collect()
    };
    struct Facts {
        never: String,
        resolv: &'static str,
        route: &'static str,
        utmp: Vec<u8>,
        logind: Vec<Ipv4Addr>,
    }
    let plain = || Facts { never: file(None), resolv: "nameserver 9.9.9.9\n", route: ROUTE, utmp: Vec::new(), logind: Vec::new() };
    let run = |f: Facts| {
        let mut w = World::new();
        w.never = never_list(LocalFacts {
            never_file: Ok(f.never.as_str()),
            resolv_conf: Ok(f.resolv),
            proc_route: Ok(f.route),
            utmp: Ok(f.utmp.as_slice()),
            logind: Ok(f.logind),
        });
        let r = w.block(DRILL, 900);
        assert_eq!(w.kernel.calls > 0, r == "applied", "{r}");
        r
    };
    assert_eq!(run(plain()), "applied");
    // The site's never-file, one list at a time.
    for (list, code) in LISTS.iter().zip([
        "address_is_gateway",
        "address_is_name_server",
        "address_is_time_source",
        "address_is_notification_route",
        "address_is_management",
        "address_is_approved_machine",
        "address_in_site_network",
        "address_is_owner_session",
    ]) {
        assert_eq!(run(Facts { never: file(Some(list)), ..plain() }), code);
        // One list left out altogether refuses everything.
        let short: String = file(None).lines().filter(|l| !l.starts_with(list)).map(|l| format!("{l}\n")).collect();
        assert_eq!(run(Facts { never: short, ..plain() }), "address_list_not_supplied", "{list}");
    }
    // What the machine itself knows: its name servers (in either notation), its routes, and
    // who is logged in.
    for resolv in ["nameserver 8.8.4.4\n", "nameserver ::ffff:8.8.4.4\n", "nameserver ::ffff:808:404\n", "search x\nnameserver\t::ffff:8.8.4.4%eth0\n"] {
        assert_eq!(run(Facts { resolv, ..plain() }), "address_is_name_server", "{resolv:?}");
    }
    let route = "Iface\tDestination\tGateway \tFlags\neth0\t00000000\t04040808\t0003\n";
    assert_eq!(run(Facts { route, ..plain() }), "address_is_gateway");
    let mut utmp = vec![0u8; hostblock::UTMP_RECORD];
    utmp[..2].copy_from_slice(&UTMP_USER_PROCESS.to_ne_bytes());
    utmp[348..364].copy_from_slice(&DRILL.to_ipv6_mapped().octets());
    assert_eq!(run(Facts { utmp, ..plain() }), "address_is_owner_session");
    assert_eq!(run(Facts { logind: vec![DRILL], ..plain() }), "address_is_owner_session");
}

fn swap(items: &mut [String], at: usize, from: &str, to: &str) {
    assert!(items[at].contains(from), "{from} in {}", items[at]);
    items[at] = items[at].replacen(from, to, 1);
}

fn elems(items: &mut [String], list: &str) {
    swap(items, 3, r#""timeout":900"#, &format!(r#""timeout":900,"elem":[{list}]"#));
}

#[test]
fn drill_4_a_table_that_drifted_is_refused_and_left_alone() {
    const DRIFTS: [(&str, Drift); 29] = [
        ("no set", |i| drop(i.remove(3))),
        ("no rule", |i| drop(i.remove(4))),
        ("no chain", |i| drop(i.remove(2))),
        ("no table", |i| drop(i.remove(1))),
        ("two rules", |i| i.push(i[4].clone())),
        ("two sets", |i| i.push(i[3].clone())),
        ("two chains", |i| i.push(i[2].clone())),
        ("a second set", |i| i.push(i[3].replace("\"v4\"", "\"v5\""))),
        ("a map", |i| i.push(i[3].replace("\"set\"", "\"map\""))),
        ("a dormant table", |i| swap(i, 1, r#""handle":1"#, r#""handle":1,"flags":["dormant"]"#)),
        ("a chain that drops", |i| swap(i, 2, "accept", "drop")),
        ("a chain on another hook", |i| swap(i, 2, r#""hook":"input""#, r#""hook":"forward""#)),
        ("a rule that accepts", |i| swap(i, 4, r#"{"drop":null}"#, r#"{"accept":null}"#)),
        ("a rule on destination", |i| swap(i, 4, "saddr", "daddr")),
        ("a rule turned round", |i| swap(i, 4, "\"==\"", "\"!=\"")),
        ("a rule with more in its counter", |i| swap(i, 4, r#""bytes":0}"#, r#""bytes":0},"accept":null"#)),
        ("a rule on another set", |i| swap(i, 4, "@v4", "@v5")),
        ("a set of networks", |i| swap(i, 3, r#"["timeout"]"#, r#"["timeout","interval"]"#)),
        ("a set without timeouts", |i| swap(i, 3, r#""flags":["timeout"],"#, "")),
        ("a longer default", |i| swap(i, 3, r#""timeout":900"#, r#""timeout":3600"#)),
        ("another size", |i| swap(i, 3, r#""size":64"#, r#""size":65"#)),
        ("a network element", |i| elems(i, r#"{"elem":{"val":{"prefix":{"addr":"8.8.4.0","len":24}},"expires":9}}"#)),
        ("a bare element", |i| elems(i, r#""8.8.4.4""#)),
        ("an IPv6 element", |i| elems(i, r#"{"elem":{"val":"::1","expires":9}}"#)),
        ("an element for too long", |i| elems(i, r#"{"elem":{"val":"8.8.4.4","timeout":901,"expires":9}}"#)),
        ("an element for ever", |i| elems(i, r#"{"elem":{"val":"8.8.4.4","timeout":0}}"#)),
        ("an element past its own end", |i| elems(i, r#"{"elem":{"val":"8.8.4.4","timeout":60,"expires":61}}"#)),
        ("one element twice", |i| elems(i, r#"{"elem":{"val":"8.8.4.4","expires":9}},{"elem":{"val":"8.8.4.4","expires":8}}"#)),
        ("more elements than fit", |i| {
            let all: Vec<String> = (0..65).map(|n| format!(r#"{{"elem":{{"val":"8.8.4.{n}","expires":9}}}}"#)).collect();
            elems(i, &all.join(","));
        }),
    ];
    for (what, drift) in DRIFTS {
        let mut w = World::new();
        w.kernel.present = true;
        w.kernel.drift = Some(drift);
        assert_eq!(w.block(DRILL, 900), "block_table_unexpected", "{what}");
        w.put("u.req", &unblock_line(DRILL));
        assert_eq!(w.results(), ["block_table_unexpected"], "{what}");
        assert!(w.kernel.scripts.is_empty(), "{what}: {:?}", w.kernel.scripts);
        assert_eq!(w.caps(), (0, 0), "{what}");
    }
    for garbage in ["", "{", "{}", "[]", "nonsense", r#"{"nftables":{}}"#, r#"{"nftables":[]}"#, r#"{"nftables":[1]}"#, r#"{"nftables":[],"nftables":[]}"#] {
        let mut w = World::new();
        w.kernel.present = true;
        w.kernel.garbage = Some(garbage);
        let r = w.block(DRILL, 900);
        assert!(matches!(r, "nft_output_unreadable" | "block_table_unexpected"), "{garbage:?}: {r}");
        assert!(w.kernel.scripts.is_empty() && w.caps() == (0, 0), "{garbage:?}");
    }
}

#[test]
fn drill_4_elements_someone_else_added_count_as_blocks_in_force() {
    for n in [1u8, 2, 64] {
        let mut w = World::new();
        w.kernel.present = true;
        w.kernel.elements = (0..n).map(|i| (Ipv4Addr::new(9, 9, 9, i), 900, 1_900)).collect();
        assert_eq!(w.block(DRILL, 900), "block_already_active");
        assert!(w.kernel.scripts.is_empty() && w.caps() == (0, 0));
        // Once they end, the day is still whole.
        w.clocks.pass(900);
        assert_eq!(w.block(DRILL, 900), "applied");
    }
    // The kernel counts elements that ended and are not swept yet; nft lists none of them.
    let mut w = World::new();
    w.kernel.present = true;
    w.kernel.drift = Some(|i| swap(i, 3, r#""size":64"#, r#""size":64,"count":3"#));
    assert_eq!(w.block(DRILL, 900), "applied");
}

#[test]
fn drill_4_drift_between_the_add_and_the_read_back_is_not_called_a_block() {
    // Another element beside ours: ours goes, theirs stays.
    let mut w = World::new();
    w.kernel.beside = Some(SECOND);
    assert_eq!(w.block(DRILL, 900), "block_readback_failed");
    assert_eq!(w.in_force(), [SECOND]);
    assert_eq!(w.kernel.scripts.last().unwrap(), &delete_script(DRILL));

    // Ours, but not as asked: no end in sight (nft prints no time left), another length. (The
    // changes fit only while the element is listed, so no `swap` here.)
    let odd: [Drift; 3] = [
        |i| i[3] = i[3].replace(r#","expires":300"#, ""),
        |i| i[3] = i[3].replace(r#""expires":300"#, r#""expires":0"#),
        |i| i[3] = i[3].replace(r#""timeout":300"#, r#""timeout":600"#),
    ];
    for drift in odd {
        let mut w = World::new();
        assert_eq!(w.block(DRILL, 300), "applied", "the same without the drift");
        let mut w = World::new();
        w.kernel.drift_after_add = true;
        w.kernel.drift = Some(drift);
        assert_eq!(w.block(DRILL, 300), "block_readback_failed");
        assert!(w.in_force().is_empty());
        assert_eq!(w.kernel.scripts.last().unwrap(), &delete_script(DRILL));
    }

    // The table itself changed: it is not touched again, and that is said.
    let mut w = World::new();
    w.kernel.drift_after_add = true;
    w.kernel.drift = Some(|i| drop(i.remove(4)));
    assert_eq!(w.block(DRILL, 300), MAY_BE_IN_FORCE);
    assert_eq!(w.kernel.scripts.last().unwrap(), &add_script(DRILL, 300));
    w.clocks.pass(300);
    assert!(w.in_force().is_empty(), "the kernel's timeout ends it");
}
