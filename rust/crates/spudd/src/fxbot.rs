//! One bounded case producer child, outside the queue transaction and model workers.
//!
//! Off unless `SPUDGUARD_CASE_WORKER` is `lookup` or `intake` (intake also needs
//! `SPUDGUARD_CASES_ENABLED=1`): without it there is no child and no `fxbot_worker` health member.
//! The child ([`WORKER`], `fxbot/worker.py`) prints one JSON line of its ledger's use as its last
//! output; the manager reads at most [`REPORT_BYTES`] of the end of it on a thread of its own and
//! shows it in health with what line 1 knows of the route (`route_health`).
use crate::live_front::RouteFacts;
use serde::Deserialize;
use std::{
    io::Read,
    path::Path,
    process::{Child, Command, Stdio},
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// The worker's program.
const WORKER: &str = include_str!("fxbot/worker.py");
/// Bytes of the end of the worker's output kept for its report.
const REPORT_BYTES: usize = 4096;

/// The worker's last report of its ledger (`None` until one was read).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
struct Report {
    ledger_used: Option<u64>,
    ledger_cap: Option<u64>,
    /// Seconds since 1970 of the last new submission.
    last_submit_at: Option<i64>,
    /// The class of a ledger archive failure in the last run.
    archive_error: Option<String>,
    /// The fixed class of an intake step that raised in the last run (the run went on to prune
    /// and report).
    step_error: Option<String>,
    /// Requests held for a missing or different source binding (never pruned automatically).
    binding_holds: Option<u64>,
}

/// The worker's program and its fixed time limits, as `/usr/bin/timeout` runs it.
const LIMITS: [&str; 2] = ["--kill-after=5s", "90s"];
/// Longest wait for a running worker when the manager stops, after asking it to stop.
const STOP_WAIT: Duration = Duration::from_secs(10);
/// Longest wait, at shutdown, for the `kill` program, for the group to go after SIGKILL, and for
/// the worker to be reaped. Shutdown takes at most `STOP_WAIT` and four of these.
const KILL_WAIT: Duration = Duration::from_secs(2);

pub(crate) struct Worker {
    intake: bool,
    child: Option<Child>,
    next: Instant,
    status: &'static str,
    reader: Option<JoinHandle<Vec<u8>>>,
    report: Report,
    /// How the last run ended (`None` before the first): kept apart from `running`.
    last_exit: Option<&'static str>,
    /// Tests only: a stand-in for the worker (the arguments after `/usr/bin/timeout`).
    #[cfg(test)]
    stand_in: Option<Vec<String>>,
}

impl Worker {
    pub(crate) fn configured() -> Option<Self> {
        Self::from_switches(
            std::env::var("SPUDGUARD_CASE_WORKER").ok().as_deref(),
            std::env::var("SPUDGUARD_CASES_ENABLED").ok().as_deref(),
        )
    }

    fn from_switches(mode: Option<&str>, permission: Option<&str>) -> Option<Self> {
        let intake = match mode {
            Some("lookup") => false,
            Some("intake") => permission == Some("1"),
            _ => return None,
        };
        Some(Self {
            intake,
            child: None,
            next: Instant::now(),
            status: "idle",
            reader: None,
            report: Report::default(),
            last_exit: None,
            #[cfg(test)]
            stand_in: None,
        })
    }

    /// Read the last report once its reader has finished (never waits for it).
    fn collect_report(&mut self) {
        if !self.reader.as_ref().is_some_and(JoinHandle::is_finished) {
            return;
        }
        if let Some(Ok(bytes)) = self.reader.take().map(JoinHandle::join)
            && let Some(report) = parse_report(&bytes)
        {
            self.report = report;
        }
    }

    pub(crate) fn tick(&mut self, state: &Path, pressure: bool) {
        let now = Instant::now();
        self.collect_report();
        if let Some(child) = &mut self.child {
            self.status = match child.try_wait() {
                Ok(None) => return,
                Err(_) => "worker_error",
                Ok(Some(exit)) => match exit.code() {
                    Some(0) => "idle",
                    Some(10) => "held",
                    Some(11) => "reconciled",
                    Some(12) => "ledger_full",
                    _ => "worker_error",
                },
            };
            self.child = None;
            self.last_exit = Some(self.status);
            self.next = now + Duration::from_secs(60);
            self.collect_report();
        }
        if pressure || now < self.next {
            return;
        }
        let mut cmd = Command::new("/usr/bin/timeout");
        cmd.env_clear().env("PATH", "/usr/bin:/bin");
        #[cfg(test)]
        let stand_in = self.stand_in.clone();
        #[cfg(not(test))]
        let stand_in: Option<Vec<String>> = None;
        match stand_in {
            Some(args) => cmd.args(args),
            None => cmd.args(LIMITS).args(["/usr/bin/python3", "-IB", "-c", WORKER]).arg(state.join("shadow-queue.sqlite")),
        };
        // Its own process group (as `timeout` makes one itself), so shutdown can stop every
        // process the worker started.
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        cmd
            .stdin(Stdio::piped())
            // A reader still waiting on an earlier run's output: this run's report is not read.
            .stdout(if self.reader.is_none() { Stdio::piped() } else { Stdio::null() })
            .stderr(Stdio::null());
        if self.intake {
            cmd.env("SPUDGUARD_CASES_ENABLED", "1");
        }
        match cmd.spawn() {
            Ok(mut child) => {
                if let Some(mut out) = child.stdout.take() {
                    self.reader = std::thread::Builder::new()
                        .name("spudd-fxbot-report".into())
                        .spawn(move || {
                            // Read to the end (a writer is never cut off), keep only the end.
                            let mut keep = Vec::new();
                            let mut buf = [0u8; 1024];
                            while let Ok(n @ 1..) = out.read(&mut buf) {
                                keep.extend_from_slice(buf.get(..n).unwrap_or_default());
                                if keep.len() > REPORT_BYTES {
                                    keep.drain(..keep.len() - REPORT_BYTES);
                                }
                            }
                            keep
                        })
                        .ok();
                }
                self.child = Some(child);
                self.status = "running";
            }
            Err(_) => {
                self.status = "worker_error";
                self.last_exit = Some("worker_error");
                self.next = now + Duration::from_secs(60);
            }
        }
    }

    /// The `fxbot_worker` health member: the worker's status, its mode and the route's health.
    pub(crate) fn health(&self, facts: Option<&RouteFacts>) -> serde_json::Value {
        let receipts = facts.filter(|f| f.receipts);
        let forward_cap = crate::live_front::receipt::MAX_ATTACHMENTS;
        // An unknown count never trips the state (nor reads as zero below).
        let receipts_full = receipts.is_some_and(|f| {
            f.forward.is_some_and(|n| n >= forward_cap)
                || (f.unscreened_cap > 0 && f.unscreened.is_some_and(|n| n >= f.unscreened_cap))
                || f.staged.is_some_and(|n| n >= crate::live_front::receipt::MAX_STAGED)
        });
        let binding_held = self.report.binding_holds.is_some_and(|n| n > 0);
        let ledger_full = self.report.ledger_used.zip(self.report.ledger_cap).is_some_and(|(used, cap)| cap > 0 && used >= cap);
        let state = match self.status {
            "worker_error" => "worker_error",
            _ if self.status == "ledger_full" || ledger_full || receipts_full => "full",
            "held" => "held",
            _ if binding_held => "held",
            _ => "ok",
        };
        serde_json::json!({
            "status": self.status,
            "last_exit": self.last_exit,
            "last_error": self.report.step_error,
            "binding_holds": self.report.binding_holds,
            "mode": if self.intake { "intake" } else { "lookup" },
            "route_health": {
                "state": state,
                "receipts_used": receipts.and_then(|f| f.forward.zip(f.unscreened)).map(|(a, b)| a + b),
                "receipts_cap": receipts.map(|f| forward_cap + f.unscreened_cap),
                "ledger_used": self.report.ledger_used,
                "ledger_cap": self.report.ledger_cap,
                "cases_waiting": facts.and_then(|f| f.cases_waiting),
                "front_asked_zero_hours": facts.and_then(|f| f.asked_zero_hours),
                "last_submit_at": self.report.last_submit_at.map(rfc3339),
                "receipts_staged": receipts.and_then(|f| f.staged),
                "receipt_archive_fault": receipts.and_then(|f| f.archive_fault),
                "ledger_archive_error": self.report.archive_error,
            },
        })
    }
}

/// The last line of the worker's output, when it is its report.
fn parse_report(bytes: &[u8]) -> Option<Report> {
    let line = bytes.split(|b| *b == b'\n').rev().find(|l| !l.iter().all(u8::is_ascii_whitespace))?;
    let mut report: Report = serde_json::from_slice(line).ok()?;
    let class = |e: &String| e.len() <= 64 && e.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    report.archive_error = report.archive_error.filter(class);
    report.step_error = report.step_error.filter(class);
    Some(report)
}

/// RFC 3339 text (UTC, whole seconds) of seconds since 1970.
fn rfc3339(secs: i64) -> String {
    let secs = secs.max(0);
    let (day, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    format!("{}T{:02}:{:02}:{:02}Z", crate::brief_days::date(day), rest / 3600, rest % 3600 / 60, rest % 60)
}

/// Processes of process group `group` still running (zombies aside), from `/proc`; `None` when
/// it cannot be read (then taken as still running).
fn group_members(group: u32) -> Option<usize> {
    let group = group.to_string();
    let mut n = 0;
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        if !entry.file_name().to_str().is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        // "pid (name) state ppid pgrp ...": the name may hold spaces and parentheses.
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else { continue };
        let Some((_, rest)) = stat.rsplit_once(')') else { continue };
        let mut fields = rest.split_whitespace();
        let (state, pgrp) = (fields.next(), fields.nth(1));
        if pgrp == Some(group.as_str()) && state != Some("Z") {
            n += 1;
        }
    }
    Some(n)
}

/// Send `signal` to every process of group `group` with the `kill` program, waiting for it at
/// most [`KILL_WAIT`]; a helper that does not finish is killed and left unwaited.
fn signal_group(group: u32, signal: &str) {
    let Ok(mut helper) = Command::new("/usr/bin/kill")
        .env_clear()
        .args([signal, "--", &format!("-{group}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    if !reaped_by(&mut helper, Instant::now() + KILL_WAIT) {
        let _ = helper.kill();
        reaped_by(&mut helper, Instant::now() + KILL_WAIT);
    }
}

/// Wait for `child` until `until` at most; true once it is reaped.
fn reaped_by(child: &mut Child, until: Instant) -> bool {
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return true,
            Ok(None) if Instant::now() >= until => return false,
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// The manager stops: every process of the running worker's group is asked to stop (SIGTERM;
/// `timeout` also passes it on), waited for at most [`STOP_WAIT`], then the group is killed
/// (SIGKILL) and waited for at most [`KILL_WAIT`]; the worker is then reaped, waited for at most
/// [`KILL_WAIT`]. The worker leads its own group, and is not reaped before the end, so its id
/// stays its group's. Shutdown never waits on a hung worker or one of its children for its
/// whole time limit, nor on the `kill` program.
impl Drop for Worker {
    fn drop(&mut self) {
        let Some(child) = &mut self.child else { return };
        drop(child.stdin.take());
        let group = child.id();
        let running = || group_members(group) != Some(0);
        if running() {
            signal_group(group, "-TERM");
        }
        let until = Instant::now() + STOP_WAIT;
        while running() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        if running() {
            signal_group(group, "-KILL");
            let until = Instant::now() + KILL_WAIT;
            while running() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        if !reaped_by(child, Instant::now() + KILL_WAIT) {
            let _ = child.kill();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    #[test]
    fn fxbot_worker_is_absent_by_default_and_lookup_never_enables_intake() {
        assert!(Worker::from_switches(None, Some("1")).is_none());
        assert!(Worker::from_switches(Some("other"), Some("1")).is_none());
        for (mode, permission, intake) in
            [("lookup", Some("1"), false), ("intake", None, false), ("intake", Some("1"), true)]
        {
            assert_eq!(Worker::from_switches(Some(mode), permission).map(|w| w.intake), Some(intake));
        }
    }

    #[test]
    fn route_health_reads_the_last_report_and_shows_a_full_route() {
        let mut worker = Worker::from_switches(Some("lookup"), None).unwrap();
        let empty = worker.health(None);
        assert_eq!(empty["mode"], "lookup");
        assert_eq!(empty["route_health"]["state"], "ok");
        assert!(empty["route_health"]["ledger_used"].is_null() && empty["route_health"]["last_submit_at"].is_null());
        let out = b"noise\n{\"ledger_used\":512,\"ledger_cap\":512,\"last_submit_at\":1794560400,\"archive_error\":\"Bad Name\"}\n\n";
        worker.report = parse_report(out).unwrap();
        assert!(worker.report.archive_error.is_none());
        let facts = RouteFacts { receipts: true, forward: Some(3), unscreened: Some(1), staged: Some(0), unscreened_cap: 128, cases_waiting: Some(2), asked_zero_hours: Some(1.5), ..Default::default() };
        let health = worker.health(Some(&facts));
        let route = &health["route_health"];
        assert_eq!(route["state"], "full");
        assert_eq!((route["receipts_used"].as_i64(), route["receipts_cap"].as_i64()), (Some(4), Some(256)));
        assert_eq!(route["last_submit_at"], "2026-11-13T09:00:00Z");
        assert_eq!((route["cases_waiting"].as_i64(), route["front_asked_zero_hours"].as_f64()), (Some(2), Some(1.5)));
        assert!(parse_report(b"not json\n").is_none());
        assert_eq!(route.as_object().unwrap().len(), 11);
        // K9: an unknown count is null and never trips the state.
        worker.report = parse_report(b"{\"ledger_used\":1,\"ledger_cap\":512,\"step_error\":\"intake_failed\",\"binding_holds\":0}\n").unwrap();
        let unknown = RouteFacts { receipts: true, unscreened_cap: 128, ..Default::default() };
        let health = worker.health(Some(&unknown));
        assert_eq!(health["route_health"]["state"], "ok");
        assert!(health["route_health"]["receipts_used"].is_null() && health["route_health"]["receipts_staged"].is_null());
        assert_eq!((health["last_error"].as_str(), health["binding_holds"].as_u64()), (Some("intake_failed"), Some(0)));
        assert!(health["last_exit"].is_null());
        // A held binding shows as held.
        worker.report.binding_holds = Some(1);
        assert_eq!(worker.health(Some(&unknown))["route_health"]["state"], "held");
    }

    /// K5: a hung worker (it ignores SIGTERM) is reaped by its time limit with the exit kept apart
    /// from `running`, and a manager stopping while one runs does not wait for its time limit.
    #[test]
    fn a_hung_worker_is_reaped_and_does_not_hold_up_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let hung = |limit: &str| -> Vec<String> {
            let script = format!("trap '' TERM; echo $$ > {}; exec /bin/sleep 600", pid_file.display());
            ["--kill-after=1s", limit, "/bin/sh", "-c", &script].iter().map(|s| (*s).to_owned()).collect()
        };
        let gone = |pid: &str| {
            std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |stat| stat.contains(") Z "))
        };
        // Reaped by its own time limit (1 s, then killed 1 s later).
        let mut worker = Worker::from_switches(Some("lookup"), None).unwrap();
        worker.stand_in = Some(hung("1s"));
        worker.tick(dir.path(), false);
        assert_eq!(worker.health(None)["status"], "running");
        let began = Instant::now();
        while worker.child.is_some() && began.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(100));
            worker.tick(dir.path(), false);
        }
        assert!(worker.child.is_none(), "reaped within its time limit");
        let health = worker.health(None);
        assert_eq!((health["status"].as_str(), health["last_exit"].as_str()), (Some("worker_error"), Some("worker_error")));
        let pid = std::fs::read_to_string(&pid_file).unwrap().trim().to_owned();
        let began = Instant::now();
        while !gone(&pid) && began.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(gone(&pid));
        // The manager stops while a hung worker runs with a long limit: done in seconds, worker gone.
        std::fs::remove_file(&pid_file).unwrap();
        let mut worker = Worker::from_switches(Some("lookup"), None).unwrap();
        worker.stand_in = Some(hung("600s"));
        worker.tick(dir.path(), false);
        let began = Instant::now();
        while !pid_file.exists() && began.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let pid = std::fs::read_to_string(&pid_file).unwrap().trim().to_owned();
        let began = Instant::now();
        drop(worker);
        assert!(began.elapsed() < STOP_WAIT + Duration::from_secs(2));
        let began = Instant::now();
        while !gone(&pid) && began.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(gone(&pid), "the hung worker did not outlive the manager");
    }

    /// L7: the worker's wrapper stops on SIGTERM but a process it started ignores SIGTERM (and
    /// `timeout`'s own SIGKILL never comes, as `timeout` has already gone). Shutdown returns
    /// within its limit and no process of the worker's group remains.
    #[test]
    fn a_descendant_that_ignores_term_goes_with_its_group_and_shutdown_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let inner = format!("trap '' TERM; echo $$ > {}; exec /bin/sleep 600", pid_file.display());
        let outer = format!("/bin/sh -c \"{inner}\" & wait");
        let mut worker = Worker::from_switches(Some("lookup"), None).unwrap();
        worker.stand_in = Some(["--kill-after=600s", "600s", "/bin/sh", "-c", &outer].iter().map(|s| (*s).to_owned()).collect());
        worker.tick(dir.path(), false);
        let group = worker.child.as_ref().unwrap().id();
        let began = Instant::now();
        while std::fs::read_to_string(&pid_file).map_or(true, |p| p.trim().is_empty()) && began.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let pid = std::fs::read_to_string(&pid_file).unwrap().trim().to_owned();
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let pgrp = stat.rsplit_once(')').unwrap().1.split_whitespace().nth(2).unwrap().to_owned();
        assert_eq!(pgrp, group.to_string(), "the descendant is in the worker's group");
        assert!(group_members(group).unwrap() >= 3, "timeout, the shell and the descendant");
        let began = Instant::now();
        drop(worker);
        let took = began.elapsed();
        assert!(took < STOP_WAIT + KILL_WAIT * 4, "{took:?}");
        assert_eq!(group_members(group), Some(0), "no process of the group remains");
    }
}
