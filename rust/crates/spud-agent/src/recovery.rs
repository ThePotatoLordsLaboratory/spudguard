//! Whether the condition behind a latched fault is over ("recovered"), from evidence the
//! sensor itself holds, kind by kind.
//!
//! A latch keeps the evidence that something may have been missed. It stays latched, with its
//! count and times, until it has been quiet for a day of running ([`crate::state`]); nothing
//! here clears, retires or hides one, and a reconnect clears nothing. This module only says,
//! beside each latch, whether the sensor can show that the condition is over now. A fault
//! that recovered is still a fault that happened: what was missed during it is not read
//! again (a file that came and went before a re-read, lines of a log rotated away, the
//! missing parts of an audit event stay missing).
//!
//! The sensor gives one of three answers per latched condition: recovered, not recovered,
//! or nothing (it cannot say). A wrong "recovered" hides a real loss from the owner; a wrong
//! "not recovered" only costs attention; so when the sensor cannot know, it says nothing.
//!
//! "Delivered" below means: every record the sensor had spooled when the fault was last seen
//! (the highest spool sequence then) has been acknowledged by the manager since, and the
//! manager acknowledged something after the fault (so a spool that was empty then still needs
//! a delivery that worked).
//!
//! "Later" never reads a clock: a clock can be set back, and evidence saved before a fault can
//! then carry a larger time than the fault. Each fault takes the next number of a durable
//! order that only goes up ([`state::ORDER`]) when it is latched; each piece of evidence is
//! stamped with the order's value when it began. Evidence is later than the fault exactly
//! when its stamp is at least the fault's number. Spool and gap positions are sequences too.
//!
//! A mark belongs to one occurrence: the latch row carries the order number it was marked
//! with (`latches.mark_ord`), and the mark must carry the same number and count
//! ([`state::latch_mark`]). A latch without a mark of its own (an older build made it, or
//! made it again after retiring it, or counted it since) gets no answer at all, for every
//! kind: not "not recovered", which would be as untrue after an upgrade as "recovered". Its
//! next occurrence is marked and judged from then on.
//!
//! `fim_loss` never says recovered in this build. That would need proof that every folder
//! is watched and every entry was read since the fault, and a finished pass does not prove
//! it: a read can fail after the listing (an entry's metadata), and making the watches is a
//! walk of its own whose failures a pass does not see. The sensor says not recovered when it
//! knows the watch is not whole now ([`fim_known_broken`], from state kept across a
//! restart), and nothing otherwise. A later build may claim recovery once completeness is
//! proven.
//!
//! | Latch | Set when | Answer |
//! |---|---|---|
//! | `uplink_incomplete` | two delivery attempts in a row failed | recovered when delivered, else not |
//! | `source_loss` | a gap was recorded for any source (a log rotated or cut, a journal discontinuity, a file-watch gap), or a file-watch event loss was not re-read in time | recovered when delivered and no gap row given out up to the fault is still waiting for the manager's acknowledgement (rows go only when the report of them is acknowledged), else not |
//! | `journal_loss` | the native journal reader met a discontinuity (it resumes past it) | recovered when delivered and every journal gap row given out up to the fault was acknowledged, else not |
//! | `audit_incomplete` | an audit event was sent without all its parts | recovered when delivered (the event, marked incomplete, reached the manager), else not |
//! | `fim_loss` | any file-watch loss (see [`crate::fim_watch::FIM_LOSS_REASONS`]) | never recovered; not recovered when [`fim_known_broken`] says so; otherwise nothing |
//! | `fim_reader` | the root reader, once used, stayed missing, stale or refused past its grace | recovered when a check that began after the fault found the reader `ok`, else not |
//! | `source_incomplete` | a source failed in a turn (its own failure, lines lost, a full spool, lagging) | recovered when a turn that began after the fault was saved and no source is failing now (every status `ok`, `new` or `retired`), else not |
//! | `health_incomplete` | a health record could not be admitted | recovered when a health record built after the fault was admitted, else not |
//! | `audit_retirement_incomplete` | retiring audit groups failed at the start of a turn | recovered when a turn that began after the fault was saved (each turn retires again; a failure would have latched again), else not |
//! | `scheduling_clock_uncertain` | the clock was found behind the last saved time; the schedule was rebased | recovered when a turn that began after the fault was saved, else not. The times of records collected around the step stay as they were |
//! | `canary_incomplete` | a configured canary ([`crate::canary`]) is not armed, or a canary event was dropped | nothing: what touched it meanwhile was not seen |
//! | any other | (none in this build) | nothing |
//! | any, without a mark of its own | an older build made it | nothing |
use crate::{error::AgentError, state};
use spud_store::rusqlite::{Connection, OptionalExtension, params};

/// The answer for the latch `l` (see the module's table): `Some(true)` recovered,
/// `Some(false)` not recovered, `None` the sensor cannot say.
pub fn recovered(db: &Connection, l: &state::LatchRow) -> Result<Option<bool>, AgentError> {
    let Some(mark) = state::latch_mark(db, l)? else { return Ok(None) };
    let after = |stamp: Option<i64>| stamp.is_some_and(|e| e >= mark.ord);
    Ok(Some(match l.name.as_str() {
        "uplink_incomplete" | "audit_incomplete" => delivered(db, &mark)?,
        "source_loss" => delivered(db, &mark)? && gaps_acknowledged(db, None, mark.gap_high)?,
        "journal_loss" => delivered(db, &mark)? && gaps_acknowledged(db, Some("journal"), mark.gap_high)?,
        "fim_loss" => return Ok(fim_known_broken(db)?.then_some(false)),
        "fim_reader" => {
            if !state::table_exists(db, "fim_reader_state")? {
                return Ok(Some(false));
            }
            let row: Option<(String, Option<i64>)> = db
                .query_row("SELECT status,checked_ord FROM fim_reader_state WHERE id=1", [], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            row.is_some_and(|(status, checked)| status == "ok" && after(checked))
        }
        "source_incomplete" => {
            after(state::evidence(db, "evidence_turn")?)
                && state::table_exists(db, "endpoint_sources")?
                && !db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM endpoint_sources WHERE status NOT IN ('ok','new','retired'))",
                    [],
                    |r| r.get::<_, bool>(0),
                )?
        }
        "health_incomplete" => after(state::evidence(db, "evidence_health")?),
        "audit_retirement_incomplete" | "scheduling_clock_uncertain" => after(state::evidence(db, "evidence_turn")?),
        _ => return Ok(None),
    }))
}

/// The answer for all latched conditions together: `Some(false)` when any is known not
/// recovered; `Some(true)` only when every one is known recovered; `None` otherwise (nothing
/// latched, or one the sensor cannot say about and none known not recovered).
pub fn all_recovered(db: &Connection, latched: &[state::LatchRow]) -> Result<Option<bool>, AgentError> {
    if latched.is_empty() {
        return Ok(None);
    }
    let mut all = Some(true);
    for l in latched {
        match recovered(db, l)? {
            Some(false) => return Ok(Some(false)),
            None => all = None,
            Some(true) => {}
        }
    }
    Ok(all)
}

/// Whether the sensor knows its file watch is not whole now, from state kept across a
/// restart:
/// - a re-read after lost events is under way (`fim_loss_state.open_ms`);
/// - the last re-read after lost events did not finish: cut short, over an hour, or the
///   sensor stopped first (`fim_loss_state.last_episode`), and no full scan has stood in for
///   it yet (every root scanned whole from a start after it ended: then `covered`);
/// - the newest finished scan of a root this pack watches was cut short or could not read
///   something (`fim_roots.last_scan_whole = 0`), as this build wrote it (a scan an older build
///   finished since makes it not known: no answer on its account);
/// - the watch of a root was last made with a read failing (`fim_roots.watch_whole = 0`);
/// - the real-time watch could not be made at the last start (`fim_watch_now.realtime = 0`);
/// - a folder has no watch and nothing covers it (a `fim_watch_holes` row of any reason but
///   `absent` and `covered_by_reader`: a watch the kernel refused, a link, the watch bound, a
///   folder closed by permission, or a reader that does not cover it now).
pub fn fim_known_broken(db: &Connection) -> Result<bool, AgentError> {
    let any = |table: &str, sql: &str| -> Result<bool, AgentError> {
        Ok(state::table_exists(db, table)? && db.prepare_cached(sql)?.query_row([], |r| r.get::<_, bool>(0))?)
    };
    Ok(any(
        "fim_loss_state",
        "SELECT EXISTS(SELECT 1 FROM fim_loss_state WHERE open_ms IS NOT NULL
            OR last_episode IN ('cut_short','late','open_at_start'))",
    )? || any(
        "fim_roots",
        "SELECT EXISTS(SELECT 1 FROM fim_roots WHERE (last_scan_whole = 0
                AND coverage_run = (SELECT run_ord FROM fim_watch_now WHERE id=1))
            OR watch_whole = 0)",
    )? || any("fim_watch_now", "SELECT EXISTS(SELECT 1 FROM fim_watch_now WHERE realtime = 0)")?
        || any(
            "fim_watch_holes",
            "SELECT EXISTS(SELECT 1 FROM fim_watch_holes WHERE reason NOT IN ('absent','covered_by_reader'))",
        )?)
}

/// See the module text: everything spooled up to the fault acknowledged, and an
/// acknowledgement after it.
fn delivered(db: &Connection, mark: &state::LatchMark) -> Result<bool, AgentError> {
    let Some(acked_then) = mark.acked else { return Ok(false) };
    let Some(acked) = state::acked_through(db)? else { return Ok(false) };
    Ok(acked >= mark.spool_high && acked > acked_then)
}

/// No gap row (of `source`, or of any source) given out up to `gap_high` is left: each was
/// reported and the manager acknowledged the report.
fn gaps_acknowledged(db: &Connection, source: Option<&str>, gap_high: i64) -> Result<bool, AgentError> {
    let left: bool = db
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM gaps WHERE id <= ?1 AND (?2 IS NULL OR source = ?2))")?
        .query_row(params![gap_high, source], |r| r.get(0))?;
    Ok(!left)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{AgentEvent, EventSink, Route, Source};
    use crate::spool::{Limits, SpoolSink};
    use spud_proto::Value;
    use spud_wire::ids::{DeviceId, StreamName};
    use spud_wire::msg::CommitAck;

    struct Fx {
        _dir: tempfile::TempDir,
        db: spud_store::Db,
        n: i64,
    }
    impl Fx {
        fn new() -> Fx {
            let dir = crate::state::testutil::tmpdir();
            let db = state::open_state(dir.path(), 1).unwrap();
            // The supervisor's tables the evidence is read from (its own schema).
            db.execute_batch(
                "CREATE TABLE endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,
                    backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0);
                 CREATE TABLE endpoint_schedule(id INTEGER PRIMARY KEY CHECK(id=1),turn INTEGER NOT NULL CHECK(turn>=0),last_ms INTEGER NOT NULL);
                 INSERT INTO endpoint_schedule VALUES(1,0,0);
                 CREATE TABLE endpoint_meta(id INTEGER PRIMARY KEY CHECK(id=1),heartbeat_ms INTEGER NOT NULL DEFAULT -1,
                    rich_ms INTEGER NOT NULL DEFAULT -1,fault INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO endpoint_meta(id) VALUES(1);
                 INSERT INTO endpoint_sources(id,binding,status) VALUES('s1','Tail|x','ok');",
            )
            .unwrap();
            let fx = Fx { _dir: dir, db, n: 0 };
            fx.spool();
            fx
        }
        fn spool(&self) -> SpoolSink<'_> {
            let policy = spud_proto::digest::sha256_hex(b"policy");
            SpoolSink::new(&self.db, DeviceId::from_bytes([1; 32]), 1, policy, Limits::default()).unwrap()
        }
        /// One record spooled (a heartbeat stands in for any record).
        fn record(&mut self) {
            self.n += 1;
            let ev = AgentEvent::build(Source::Health, Route::RetainOnly, self.n, Map::from([("n".into(), Value::from(self.n))]))
                .unwrap();
            self.spool().admit(&[ev]).unwrap();
        }
        /// The manager acknowledges everything the spool holds (the real offer and ack path).
        fn deliver(&self) {
            let spool = self.spool();
            if spool.offer(Default::default()).unwrap().is_none() {
                return;
            }
            let sent: i64 = self.db.query_row("SELECT sent FROM uplink_identity WHERE id=1", [], |r| r.get(0)).unwrap();
            let stream = StreamName::new("telemetry").unwrap();
            spool.acknowledge(&CommitAck { stream, epoch: 1, committed_through: sent, accepted: 1, duplicates: 0 }).unwrap();
        }
        fn row(&self, name: &str) -> state::LatchRow {
            state::latch_rows(&self.db, 256).unwrap().into_iter().find(|l| l.name == name).unwrap()
        }
        fn answer(&self, name: &str) -> Option<bool> {
            recovered(&self.db, &self.row(name)).unwrap()
        }
        /// The short record's `fault_recovered` (absent: `None`) and the rich record's entry.
        fn said(&self, name: &str) -> (Option<bool>, Option<bool>) {
            // Each record built on the state as it is, then rolled back: an admitted record is
            // itself evidence for `health_incomplete`, and the two must read the same state.
            let body = |rich: bool| -> Value {
                self.db.execute_batch("BEGIN").unwrap();
                let mut sink = crate::event::MemorySink::with_capacity(1 << 20);
                crate::health::runtime_report(&self.db, &mut sink, 50_000, rich, &"03".repeat(32)).unwrap();
                self.db.execute_batch("ROLLBACK").unwrap();
                sink.documents().pop().unwrap().get("data").unwrap().clone()
            };
            let short = body(false).get("fault_recovered").map(|v| v == &Value::Bool(true));
            let rich = body(true);
            let entry = rich.get("latch_recovered").and_then(|m| m.get(name)).map(|v| v == &Value::Bool(true));
            assert_eq!(rich.get("fault_recovered").map(|v| v == &Value::Bool(true)), short, "both records say the same");
            (short, entry)
        }
        fn gap(&self, source: &str, at: i64) {
            state::record_gap(&self.db, source, "c", "rotated", (None, None, None), (None, None), (None, None), at).unwrap();
        }
        fn report_gaps(&self) {
            crate::health::report_gaps(&self.db, &mut self.spool(), 64).unwrap();
        }
        /// A supervisor turn saved, as the supervisor stamps it: with the order value when it
        /// began (here: now), and its clock time (which proves nothing).
        fn turn(&self, at: i64) {
            self.db.execute("UPDATE endpoint_schedule SET last_ms=?1 WHERE id=1", [at]).unwrap();
            state::note_evidence(&self.db, "evidence_turn", state::order_now(&self.db).unwrap()).unwrap();
        }
    }
    use spud_proto::Map;

    /// The checks every kind shares: not recovered, then the evidence, then recovered; seen
    /// again, not recovered; the latch, its count and its retirement unchanged throughout.
    fn cycle(
        name: &str,
        fault: &mut dyn FnMut(&mut Fx, i64),
        evidence: &mut dyn FnMut(&mut Fx, i64),
    ) {
        let mut f = Fx::new();
        assert_eq!(f.said(name), (None, None), "{name}: nothing latched, nothing said");
        f.record();
        fault(&mut f, 1_000);
        assert_eq!(f.answer(name), Some(false), "{name}: the fault alone");
        assert_eq!(f.said(name), (Some(false), Some(false)), "{name}");
        evidence(&mut f, 2_000);
        assert_eq!(f.answer(name), Some(true), "{name}: the evidence");
        assert_eq!(f.said(name), (Some(true), Some(true)), "{name}");
        // Nothing hidden: still latched, the same count, `fault_latched` true.
        assert!(state::latches(&f.db).unwrap().contains(&name.to_owned()), "{name}");
        let count = f.row(name).count;
        // Seen again after it recovered: not recovered until new evidence.
        f.record();
        fault(&mut f, 3_000);
        assert_eq!(f.row(name).count, count + 1);
        assert_eq!(f.answer(name), Some(false), "{name}: a second fault");
        assert_eq!(f.said(name).0, Some(false));
        evidence(&mut f, 4_000);
        assert_eq!(f.answer(name), Some(true), "{name}: the second evidence");
        // Recovered does not retire it: that still takes a day of quiet running.
        state::add_run_time(&f.db, (state::LATCH_QUIET_RUN_MS - 1) as u64).unwrap();
        assert!(state::retire_quiet_latches(&f.db, 5_000).unwrap().is_empty(), "{name}");
        state::add_run_time(&f.db, 1).unwrap();
        assert!(state::retire_quiet_latches(&f.db, 6_000).unwrap().contains(&name.to_owned()), "{name}");
        assert!(state::latches(&f.db).unwrap().is_empty(), "{name}");
        assert_eq!(f.said(name), (None, None), "{name}: retired, nothing latched");
        let marks: i64 = f.db.query_row("SELECT count(*) FROM latch_marks", [], |r| r.get(0)).unwrap();
        assert_eq!(marks, 0, "its mark goes with it");
    }

    #[test]
    fn uplink_recovers_when_everything_spooled_before_it_was_acknowledged() {
        cycle(
            "uplink_incomplete",
            &mut |f, t| state::latch(&f.db, "uplink_incomplete", t).unwrap(),
            &mut |f, _| f.deliver(),
        );
        // Delivered only in part (a record spooled before the fault still waits): not yet.
        let mut f = Fx::new();
        f.record();
        f.deliver();
        f.record();
        f.record();
        state::latch(&f.db, "uplink_incomplete", 1_000).unwrap();
        let spool = f.spool();
        spool.offer(Default::default()).unwrap();
        let first = state::acked_through(&f.db).unwrap().unwrap() + 1;
        let stream = StreamName::new("telemetry").unwrap();
        spool.acknowledge(&CommitAck { stream, epoch: 1, committed_through: first, accepted: 1, duplicates: 0 }).unwrap();
        assert_eq!(f.answer("uplink_incomplete"), Some(false), "one of two acknowledged");
        f.deliver();
        assert_eq!(f.answer("uplink_incomplete"), Some(true));
        // A spool that was empty at the fault needs a delivery after it.
        let mut f = Fx::new();
        f.record();
        f.deliver();
        state::latch(&f.db, "uplink_incomplete", 1_000).unwrap();
        assert_eq!(f.answer("uplink_incomplete"), Some(false), "nothing delivered since");
        f.record();
        f.deliver();
        assert_eq!(f.answer("uplink_incomplete"), Some(true));
    }

    #[test]
    fn audit_incomplete_recovers_when_its_records_were_delivered() {
        cycle(
            "audit_incomplete",
            &mut |f, t| state::latch(&f.db, "audit_incomplete", t).unwrap(),
            &mut |f, _| f.deliver(),
        );
    }

    #[test]
    fn a_source_loss_recovers_when_its_gap_reports_were_acknowledged() {
        for (kind, source) in [("source_loss", "tail"), ("journal_loss", "journal")] {
            cycle(
                kind,
                &mut |f, t| {
                    // A gap row latches `source_loss` itself; the journal latches its own too.
                    f.gap(source, t);
                    if kind == "journal_loss" {
                        state::latch(&f.db, kind, t).unwrap();
                    }
                },
                &mut |f, _| {
                    // Delivered, but the gap's own report not yet acknowledged: not yet.
                    f.deliver();
                    assert_eq!(f.answer(kind), Some(false), "{kind}: its gap report waits");
                    f.report_gaps();
                    f.deliver();
                },
            );
        }
        // A gap of another source does not hold the journal back; it does hold `source_loss`.
        let mut f = Fx::new();
        f.record();
        f.gap("journal", 1_000);
        state::latch(&f.db, "journal_loss", 1_000).unwrap();
        f.report_gaps();
        f.deliver();
        f.gap("tail", 1_500);
        assert_eq!(f.answer("journal_loss"), Some(true));
        assert_eq!(f.answer("source_loss"), Some(false), "the tail gap is not acknowledged");
        f.report_gaps();
        f.deliver();
        assert_eq!(f.answer("source_loss"), Some(true));
    }

    /// `fim_loss` never says recovered in this build: not recovered when the sensor knows its
    /// file watch is not whole now (each condition of [`fim_known_broken`] alone), nothing
    /// otherwise, whatever a pass did. The latch, its count and its retirement are unchanged.
    #[test]
    fn fim_loss_says_not_recovered_when_known_and_otherwise_nothing() {
        let f = Fx::new();
        state::latch(&f.db, "fim_loss", 1_000).unwrap();
        assert_eq!(f.answer("fim_loss"), None, "nothing known: no answer");
        assert_eq!(f.said("fim_loss"), (None, None), "and neither record says one");
        f.db.execute_batch(
            "INSERT INTO fim_roots(root_id,path,coverage_run) VALUES('root-a','/r',1); UPDATE fim_watch_now SET run_ord=1;",
        )
        .unwrap();
        let known: [(&str, &str); 8] = [
            ("UPDATE fim_loss_state SET open_ms=5", "UPDATE fim_loss_state SET open_ms=NULL"),
            ("UPDATE fim_loss_state SET last_episode='cut_short'", "UPDATE fim_loss_state SET last_episode='recovered'"),
            ("UPDATE fim_loss_state SET last_episode='late'", "UPDATE fim_loss_state SET last_episode=NULL"),
            ("UPDATE fim_roots SET last_scan_whole=0", "UPDATE fim_roots SET last_scan_whole=1"),
            ("UPDATE fim_roots SET watch_whole=0", "UPDATE fim_roots SET watch_whole=1"),
            ("UPDATE fim_watch_now SET realtime=0", "UPDATE fim_watch_now SET realtime=1"),
            (
                "INSERT INTO fim_watch_holes VALUES('root-a',x'61','fim_watch_failed',1)",
                "DELETE FROM fim_watch_holes",
            ),
            (
                "INSERT INTO fim_watch_holes VALUES('root-a',x'61','reader_missing',1)",
                "DELETE FROM fim_watch_holes",
            ),
        ];
        for (broken, mended) in known {
            f.db.execute_batch(broken).unwrap();
            assert_eq!(f.answer("fim_loss"), Some(false), "{broken}");
            assert_eq!(f.said("fim_loss"), (Some(false), Some(false)), "{broken}");
            f.db.execute_batch(mended).unwrap();
            assert_eq!(f.answer("fim_loss"), None, "{mended}");
        }
        // Holes that are not a lack of coverage say nothing.
        f.db.execute_batch(
            "INSERT INTO fim_watch_holes VALUES('root-a',x'61','absent',1),('root-b',x'','covered_by_reader',1)",
        )
        .unwrap();
        assert_eq!(f.answer("fim_loss"), None);
        assert!(state::latches(&f.db).unwrap().contains(&"fim_loss".to_owned()), "still latched");
    }

    #[test]
    fn fim_reader_recovers_when_the_reader_is_ok_again() {
        let reader = |f: &Fx, status: &str, t: i64| {
            let ord = state::order_now(&f.db).unwrap();
            f.db.execute(
                "INSERT INTO fim_reader_state(id,status,code,written_ms,checked_ms,roots,omitted,checked_ord)
                    VALUES(1,?1,NULL,?2,?2,1,0,?3)
                 ON CONFLICT(id) DO UPDATE SET status=excluded.status,checked_ms=excluded.checked_ms,
                    checked_ord=excluded.checked_ord",
                params![status, t, ord],
            )
            .unwrap();
        };
        cycle(
            "fim_reader",
            &mut |f, t| {
                reader(f, "missing", t);
                state::latch(&f.db, "fim_reader", t).unwrap();
            },
            &mut |f, t| {
                reader(f, "stale", t);
                assert_eq!(f.answer("fim_reader"), Some(false), "checked, but not ok");
                reader(f, "ok", t);
            },
        );
    }

    #[test]
    fn source_incomplete_recovers_after_a_later_turn_with_no_source_failing() {
        cycle(
            "source_incomplete",
            &mut |f, t| {
                f.db.execute("UPDATE endpoint_sources SET status='source_unavailable'", []).unwrap();
                f.turn(t);
                state::latch(&f.db, "source_incomplete", t).unwrap();
            },
            &mut |f, t| {
                f.turn(t);
                assert_eq!(f.answer("source_incomplete"), Some(false), "a later turn, the source still failing");
                f.db.execute("UPDATE endpoint_sources SET status='ok'", []).unwrap();
            },
        );
    }

    #[test]
    fn turn_and_health_faults_recover_after_a_later_turn_or_record() {
        for kind in ["audit_retirement_incomplete", "scheduling_clock_uncertain"] {
            cycle(
                kind,
                &mut |f, t| {
                    f.turn(t);
                    state::latch(&f.db, kind, t).unwrap();
                },
                &mut |f, t| f.turn(t),
            );
        }
        cycle(
            "health_incomplete",
            &mut |f, t| state::latch(&f.db, "health_incomplete", t).unwrap(),
            &mut |f, t| {
                // As the health record does: stamped when built, kept once admitted.
                f.db.execute("UPDATE endpoint_meta SET rich_ms=?1", [t]).unwrap();
                state::note_evidence(&f.db, "evidence_health", state::order_now(&f.db).unwrap()).unwrap();
            },
        );
    }

    /// A good run, then a restart with the clock set back and health records still refused:
    /// evidence saved before the fault (an admitted record, at a far later clock time) does
    /// not answer it. Both records say not recovered until a record built after the fault is
    /// admitted. The same for a saved turn.
    #[test]
    fn a_clock_set_back_does_not_let_old_evidence_answer_a_new_fault() {
        let f = Fx::new();
        let late = 1_900_000_000_000;
        let early = 1_000_000;
        // The good run: records admitted, turns saved, at the later clock.
        f.db.execute("UPDATE endpoint_meta SET heartbeat_ms=?1,rich_ms=?1", [late]).unwrap();
        crate::health::runtime_report(&f.db, &mut f.spool(), late, true, &"03".repeat(32)).unwrap();
        f.turn(late);
        // Restarted with the clock set back; the record cannot be admitted.
        state::latch(&f.db, "health_incomplete", early).unwrap();
        state::latch(&f.db, "scheduling_clock_uncertain", early).unwrap();
        let mut refusing = crate::event::MemorySink::with_capacity(0);
        assert!(crate::health::runtime_report(&f.db, &mut refusing, early, false, &"03".repeat(32)).is_err());
        state::latch(&f.db, "health_incomplete", early).unwrap();
        assert_eq!(f.answer("health_incomplete"), Some(false));
        assert_eq!(f.answer("scheduling_clock_uncertain"), Some(false));
        assert_eq!(f.said("health_incomplete"), (Some(false), Some(false)));
        // A record built after the fault is admitted; a turn that began after it is saved.
        crate::health::runtime_report(&f.db, &mut f.spool(), early + 60_000, false, &"03".repeat(32)).unwrap();
        assert_eq!(f.answer("health_incomplete"), Some(true));
        assert_eq!(f.answer("scheduling_clock_uncertain"), Some(false));
        f.turn(early + 60_000);
        assert_eq!(f.answer("scheduling_clock_uncertain"), Some(true));
        assert_eq!(f.said("health_incomplete").0, Some(true));
    }

    /// A latch without a mark of its own (an older build counted it since), and a name this
    /// build does not know, get no answer; the records then say nothing for them, and the
    /// short record says neither true nor false while none is known not recovered.
    #[test]
    fn what_cannot_be_shown_gets_no_answer() {
        let mut f = Fx::new();
        f.record();
        state::latch(&f.db, "uplink_incomplete", 1_000).unwrap();
        f.db.execute("UPDATE latches SET count=count+1", []).unwrap();
        f.deliver();
        assert_eq!(f.answer("uplink_incomplete"), None, "the mark is not the latch's");
        state::latch(&f.db, "made_up_condition", 1_000).unwrap();
        f.record();
        f.deliver();
        assert_eq!(f.answer("made_up_condition"), None);
        state::latch(&f.db, "audit_incomplete", 2_000).unwrap();
        f.record();
        f.deliver();
        assert_eq!(f.answer("audit_incomplete"), Some(true));
        assert_eq!(f.said("audit_incomplete"), (None, Some(true)));
        assert_eq!(f.said("uplink_incomplete"), (None, None), "not in latch_recovered");
        // One known not recovered: the short record says false.
        f.record();
        state::latch(&f.db, "audit_incomplete", 3_000).unwrap();
        assert_eq!(f.said("audit_incomplete"), (Some(false), Some(false)));
    }

    /// The exact sequence: this build marks and recovers a fault; an
    /// older build (rolled back to) retires the latch by name and later latches the same kind
    /// again with count 1, knowing nothing of marks; this build runs again. The old mark must
    /// not answer the new occurrence: no answer, before and after this build's start prunes
    /// it; the next occurrence this build sees is marked and judged again.
    #[test]
    fn an_old_mark_does_not_answer_a_fault_an_older_build_made_again() {
        let mut f = Fx::new();
        f.record();
        state::latch(&f.db, "audit_incomplete", 1_000).unwrap();
        f.deliver();
        assert_eq!(f.answer("audit_incomplete"), Some(true));
        // The older build: retirement deletes by name; a new occurrence is
        // its plain upsert, count 1, no mark. Its event is spooled and not delivered.
        f.db.execute("DELETE FROM latches WHERE name = ?1", ["audit_incomplete"]).unwrap();
        f.record();
        f.db.execute(
            "INSERT INTO latches(name, first_ms, last_ms, count, last_run_ms)
                VALUES(?1, ?2, ?2, 1, (SELECT coalesce(max(value), 0) FROM counters WHERE name = 'run_ms'))
             ON CONFLICT(name) DO UPDATE SET last_ms = max(last_ms, excluded.last_ms),
                count = min(count + 1, 9223372036854775807), last_run_ms = excluded.last_run_ms",
            spud_store::rusqlite::params!["audit_incomplete", 2_000],
        )
        .unwrap();
        assert_eq!(f.answer("audit_incomplete"), None, "the old mark is not this occurrence's");
        assert_eq!(f.said("audit_incomplete"), (None, None));
        // This build starts again: the stale mark is removed.
        let dir = f._dir.path().to_path_buf();
        let reopened = state::open_state(&dir, 3).unwrap();
        let marks: i64 = reopened.query_row("SELECT count(*) FROM latch_marks", [], |r| r.get(0)).unwrap();
        assert_eq!(marks, 0);
        drop(reopened);
        assert_eq!(f.answer("audit_incomplete"), None);
        // The next occurrence is marked: not recovered until its own event is delivered.
        f.record();
        state::latch(&f.db, "audit_incomplete", 3_000).unwrap();
        assert_eq!(f.answer("audit_incomplete"), Some(false));
        f.deliver();
        assert_eq!(f.answer("audit_incomplete"), Some(true));
    }
}
