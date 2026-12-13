//! Follow the real, live audit log for some minutes exactly as the service would,
//! and print numbers and status names only.
//!
//! ```text
//! audit_live <minutes> <audit log> [<coalesce_seconds>]
//! audit_live --self-test <minutes>
//! ```
//!
//! The first form follows `<audit log>` (for example `/var/log/audit/audit.log`) as
//! the agent's `audit_exec` source: the supervisor collects once a second on the
//! service's own schedule (a fixed one-second interval, missed turns skipped, the
//! clock taken as the service takes it) with the agent's default budgets, the boot
//! label read from the kernel (`boot_id = "auto"`), and the daemon's rotations
//! followed as they happen. The state is a private temporary directory (mode 0700,
//! under `TMPDIR`), removed at the end; there is no uplink. Every 10 seconds what the
//! agent would send is taken from the spool and acknowledged (a stand-in for the
//! manager), and counted. `coalesce_seconds` is 0 (the default, off) or 60 to 3600,
//! as the source is configured.
//!
//! The log is only ever opened read-only, by the agent's own reader (no symbolic
//! links, a regular file owned by the log's owner). No root is needed beyond read
//! access to the log and its directory: run it as a user in the log's group, or with
//! `sudo` when only root can read the log. Nothing outside the temporary directory is
//! written; the log, the daemon and its rules are not touched.
//!
//! `--self-test` writes a synthetic log of its own in the temporary directory instead,
//! in the daemon's shape (about 50 records a second in bursts, a line now and then
//! stopped half-way for a moment, renamed `.1`, `.2`, `.3` and a new file started every
//! minute) and follows it the same way, to show what a clean report looks like.
//!
//! The report is JSON on standard output. Its first member, `verdict`, says whether a
//! failing status occurred and the first one. The rest:
//! `polls` (every poll by the status it ended with), `turns_by_status` (the source's
//! status after each collection), `normal` (what a reader of a live, rotating log runs
//! into, counted: rotations followed, a rename or an append during a read, a last line
//! still being written, the file missing for a moment, a kept reader reloaded),
//! `behind` (turns behind, how often it fell behind, the largest lag in bytes and in
//! seconds, time over the lag bound), `failing` (turns failing, how often it turned
//! failing, which statuses, gaps), `groups` (groups by how they closed, incomplete
//! groups, events that would be sent) and `agent` (processor time and peak memory of
//! this process; with `--self-test` they include the writer).
//!
//! It never prints a value from the log: no command, account, path, host, serial or
//! time stamp; status names are the agent's own fixed codes, any other is `other`.
//! Errors are reported by a fixed code only. Every minute one line of counts goes to
//! standard error, so a long run shows it is alive.
#![forbid(unsafe_code)]
use serde_json::{Map, Value as J, json};
use std::{
    collections::BTreeMap,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    time::{Duration, Instant},
};

const SOURCE: &str = "live";

/// The agent's own status codes a source can have; any other is reported as `other`.
const STATUSES: [&str; 22] = [
    "ok",
    "new",
    "malformed_record",
    "source_missing",
    "resume_refused",
    "source_changed_during_read",
    "source_unavailable",
    "oversized_line_stalled",
    "quarantine_capacity",
    "gap_record_capacity",
    "admission_or_checkpoint_failed",
    "spool_full",
    "source_lagging",
    "source_changed_or_truncated",
    "checkpoint_bytes_changed",
    "rotated_file_ended_in_partial_line",
    "rotated_files_skipped",
    "source_poll_incomplete",
    "source_boot_id_unreadable",
    "source_boot_time_unreadable",
    "audit_exec_state_invalid",
    "error",
];
fn name(s: &str) -> &'static str {
    STATUSES.iter().copied().find(|k| *k == s).unwrap_or("other")
}
/// How the agent closes a group (its own names).
const CLOSED_BY: [&str; 11] = [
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
fn wall_ms() -> Result<i64, &'static str> {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| "clock")?;
    i64::try_from(d.as_millis()).map_err(|_| "clock")
}

/// What would have been sent.
#[derive(Default)]
struct Sent {
    events: u64,
    incomplete: u64,
    late: u64,
    summaries: u64,
    other: u64,
    twice: u64,
    ids: std::collections::HashSet<u64>,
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
            // Only to tell ids apart in memory; never printed.
            let d = spud_proto::digest::sha256_hex(e.record.cursor.as_deref().unwrap_or("").as_bytes());
            if !sent.ids.insert(u64::from_str_radix(d.as_str().get(..16).unwrap_or("0"), 16).unwrap_or(0)) {
                sent.twice += 1;
            }
            sent.events += 1;
            let Some(data) = e.record.body.get("data") else { continue };
            if data.get("record").and_then(spud_proto::Value::as_str) == Some("coalesced_summary") {
                sent.summaries += 1;
                continue;
            }
            if data.get("completion").and_then(spud_proto::Value::as_str) == Some("late_component") {
                sent.late += 1;
            } else if data.get("assembly_complete") != Some(&spud_proto::Value::Bool(true)) {
                sent.incomplete += 1;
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

/// The synthetic writer of `--self-test`: about 50 records a second in bursts, now and
/// then a line stopped half-way for a moment, a rotation every minute.
fn self_test_writer(log: PathBuf, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<Result<u64, &'static str>> {
    std::thread::spawn(move || {
        let open = |p: &Path| -> Result<std::fs::File, &'static str> {
            let f = std::fs::OpenOptions::new().append(true).create(true).open(p).map_err(|_| "self_test_write")?;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).map_err(|_| "self_test_write")?;
            Ok(f)
        };
        let mut f = open(&log)?;
        let (mut serial, mut seed, mut rotated) = (0u64, 7u64, Instant::now());
        let mut rng = |n: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        while !stop.load(SeqCst) {
            for _ in 0..=rng(3) {
                serial += 1;
                let ms = wall_ms()?;
                let t = format!("{}.{:03}", ms / 1000, ms % 1000);
                let lines = [
                    format!("type=SYSCALL msg=audit({t}:{serial}): arch=c000003e syscall=59 success=yes exit=0 a0=55d a1=66e a2=77f a3=0 items=2 ppid=500 pid=501 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm=\"ls\" exe=\"/usr/bin/ls\" key=\"exec\""),
                    format!("type=EXECVE msg=audit({t}:{serial}): argc=2 a0=\"ls\" a1=\"-l\""),
                    format!("type=CWD msg=audit({t}:{serial}): cwd=\"/srv\""),
                    format!("type=PATH msg=audit({t}:{serial}): item=0 name=\"/usr/bin/ls\" inode=8 dev=fd:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL"),
                    format!("type=PATH msg=audit({t}:{serial}): item=1 name=\"/lib64/ld-linux-x86-64.so.2\" inode=9 dev=fd:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL"),
                    format!("type=PROCTITLE msg=audit({t}:{serial}): proctitle=6C73002D6C"),
                ];
                for line in lines {
                    let line = format!("{line}\n");
                    if rng(40) == 0 {
                        let (a, b) = line.split_at(line.len() / 2);
                        f.write_all(a.as_bytes()).map_err(|_| "self_test_write")?;
                        std::thread::sleep(Duration::from_millis(1 + rng(20)));
                        f.write_all(b.as_bytes()).map_err(|_| "self_test_write")?;
                    } else {
                        f.write_all(line.as_bytes()).map_err(|_| "self_test_write")?;
                    }
                }
            }
            if rotated.elapsed() >= Duration::from_secs(60) {
                let n = |k: u32| PathBuf::from(format!("{}.{k}", log.display()));
                for k in (1..3).rev() {
                    if n(k).exists() {
                        std::fs::rename(n(k), n(k + 1)).map_err(|_| "self_test_rotate")?;
                    }
                }
                std::fs::rename(&log, n(1)).map_err(|_| "self_test_rotate")?;
                f = open(&log)?;
                rotated = Instant::now();
            }
            // About 50 records a second: on average 2 groups of 6 records every 240 ms.
            std::thread::sleep(Duration::from_millis(120 + rng(240)));
        }
        Ok(serial)
    })
}

#[derive(Default)]
struct Behind {
    turns: u64,
    times: u64,
    largest_bytes: i64,
    largest_age_ms: i64,
    turns_over_bound: u64,
    longest_over_bound_ms: i64,
    caught_up_after_ms: Option<i64>,
    was: bool,
}
#[derive(Default)]
struct Failing {
    turns: u64,
    times: u64,
    statuses: BTreeMap<&'static str, u64>,
    first: Option<&'static str>,
}

fn run(minutes: u64, log: Option<PathBuf>, coalesce: u32) -> Result<(J, J), &'static str> {
    let tmp = tempfile::Builder::new().prefix("spud-live-").tempdir().map_err(|_| "tmp")?;
    let d = tmp.path().to_path_buf();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).map_err(|_| "tmp_mode")?;
    let state = d.join("state");
    std::fs::create_dir(&state).map_err(|_| "tmp_mkdir")?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).map_err(|_| "tmp_mode")?;
    let stop = Arc::new(AtomicBool::new(false));
    let (path, writer) = match log {
        Some(p) => (p, None),
        None => {
            let input = d.join("input");
            std::fs::create_dir(&input).map_err(|_| "tmp_mkdir")?;
            std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o700)).map_err(|_| "tmp_mode")?;
            let p = input.join("audit.log");
            let w = self_test_writer(p.clone(), stop.clone());
            for _ in 0..100 {
                if p.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            (p, Some(w))
        }
    };
    // The log's owner, as the service is configured with it; only its metadata is read.
    let owner = std::fs::symlink_metadata(&path).map_err(|_| "log_stat")?.uid();
    let config = format!(
        "state_dir={state:?}\ndevice='{}'\nepoch=1\npolicy_digest='{}'\n[[sources]]\nid='{SOURCE}'\nkind='audit_exec'\npath={path:?}\nexpected_uid={owner}\nboot_id='auto'\ncoalesce_seconds={coalesce}\n",
        "01".repeat(32),
        "02".repeat(32),
    );
    let cfg = d.join("agent.toml");
    std::fs::write(&cfg, config).map_err(|_| "config_write")?;
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).map_err(|_| "config_mode")?;
    let config = spud_agent::supervisor::Config::parse(&cfg).map_err(|_| "config")?;
    spud_agent::collectors::check(&config).map_err(|_| "config_check")?;
    let tick_ms = u64::try_from(config.tick_ms).map_err(|_| "config")?;
    let cpu0 = cpu_times();
    // The service's clock: the wall clock at the start plus monotonic time since.
    let (start, begun) = (wall_ms()?, Instant::now());
    let now = || start.saturating_add(i64::try_from(begun.elapsed().as_millis()).unwrap_or(i64::MAX));
    let mut sup = spud_agent::collectors::open_supervisor(config, now()).map_err(|e| {
        // The agent's own fixed error code, never a value from the log.
        eprintln!("audit_live: the agent refused to start: {}", e.code());
        "supervisor_open"
    })?;
    let watch = spud_agent::state::open_state(&state, 0).map_err(|_| "state_open")?;
    let cancel = spud_agent::supervisor::Cancellation::default();
    let (mut sent, mut behind, mut failing) = (Sent::default(), Behind::default(), Failing::default());
    let mut turns_by_status: BTreeMap<&'static str, u64> = BTreeMap::new();
    let (mut turns, mut errors, mut last_status) = (0u64, 0u64, "new");
    let period = Duration::from_millis(tick_ms);
    let end = begun + Duration::from_secs(minutes * 60);
    let mut next = begun;
    while Instant::now() < end {
        // A fixed interval; a turn missed (the machine was busy) is skipped, as the service does.
        let at = Instant::now();
        if next > at {
            std::thread::sleep(next - at);
        }
        while next <= Instant::now() {
            next += period;
        }
        let t = now();
        if let Err(e) = sup.tick(t, &cancel) {
            errors += 1;
            if !spud_agent::service::retryable_busy(&e) {
                eprintln!("audit_live: a turn failed: {}", e.code());
                return Err("tick");
            }
        }
        turns += 1;
        let status: String = watch
            .query_row("SELECT status FROM endpoint_sources WHERE id=?1", [SOURCE], |r| r.get(0))
            .map_err(|_| "state_read")?;
        let status = name(&status);
        *turns_by_status.entry(status).or_default() += 1;
        if !matches!(status, "ok" | "new") {
            failing.turns += 1;
            *failing.statuses.entry(status).or_default() += 1;
            failing.first.get_or_insert(status);
            // The agent logs `source_failed` exactly when the status changes to a failing one.
            if status != last_status {
                failing.times += 1;
            }
        }
        last_status = status;
        let row: Option<(i64, Option<i64>, Option<i64>)> = watch
            .query_row("SELECT behind,bytes,oldest_age_ms FROM endpoint_backlog WHERE source=?1", [SOURCE], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .ok();
        let (is_behind, bytes, age) = row.map_or((false, None, None), |(b, n, a)| (b != 0, n, a));
        if is_behind {
            behind.turns += 1;
            behind.times += u64::from(!behind.was);
            behind.largest_bytes = behind.largest_bytes.max(bytes.unwrap_or(0));
            behind.largest_age_ms = behind.largest_age_ms.max(age.unwrap_or(0));
        } else if behind.caught_up_after_ms.is_none() && turns > 1 {
            behind.caught_up_after_ms = Some(t - start);
        }
        behind.was = is_behind;
        if let Some(since) = sup.lag().map_err(|_| "state_read")?.get(SOURCE) {
            behind.turns_over_bound += 1;
            behind.longest_over_bound_ms = behind.longest_over_bound_ms.max(t - since);
        }
        if turns.is_multiple_of(10) {
            deliver(&watch, &mut sent)?;
        }
        if turns.is_multiple_of(60) {
            eprintln!(
                "audit_live: minute {}: {} polls, {} turns failing, {} turns behind, {} events",
                turns / 60,
                sup.poll_statuses().values().sum::<u64>(),
                failing.turns,
                behind.turns,
                sent.events
            );
        }
    }
    // A clean stop, as the service's: windows of repeated commands are summarized.
    let stop_summaries = sup.flush_coalesced(now()).map_err(|_| "stop")?;
    deliver(&watch, &mut sent)?;
    stop.store(true, SeqCst);
    let written = match writer {
        Some(w) => Some(w.join().map_err(|_| "self_test_writer")??),
        None => None,
    };
    let cpu1 = cpu_times();
    let (user, system) = (cpu1.0 - cpu0.0, cpu1.1 - cpu0.1);
    let counter = |n: &str| spud_agent::state::counter(&watch, n).unwrap_or(0);
    let state_bytes: u64 = std::fs::read_dir(&state)
        .map(|it| it.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum())
        .unwrap_or(0);
    let polls: Map<String, J> =
        sup.poll_statuses().iter().map(|(k, v)| (name(k).to_owned(), json!(v))).collect();
    let by_name = |m: &BTreeMap<&'static str, u64>| J::Object(m.iter().map(|(k, v)| ((*k).to_owned(), json!(v))).collect());
    let mut closed_by = Map::new();
    for reason in CLOSED_BY {
        closed_by.insert(reason.to_owned(), json!(counter(&format!("audit_exec_closed_{reason}"))));
    }
    let mut out = Map::new();
    out.insert(
        "run".into(),
        json!({
            "mode": if written.is_some() { "self_test" } else { "live" },
            "minutes": minutes,
            "coalesce_seconds": coalesce,
            "collections": turns,
            "turn_errors": errors,
            "wall_seconds": (begun.elapsed().as_secs_f64() * 10.0).round() / 10.0,
        }),
    );
    if let Some(n) = written {
        out.insert("self_test_groups_written".into(), json!(n));
    }
    out.insert("polls".into(), json!({ "total": sup.poll_statuses().values().sum::<u64>(), "by_status": polls }));
    out.insert("turns_by_status".into(), by_name(&turns_by_status));
    out.insert(
        "normal".into(),
        json!({
            "rotations_followed": counter("tail_rotations_followed"),
            "renamed_during_read": counter("tail_renamed_during_read"),
            "append_during_proof": counter("tail_append_during_proof"),
            "partial_line_waits": counter("tail_partial_line_waits"),
            "file_missing_for_a_moment": counter("tail_path_missing"),
            "kept_reader_reloaded": counter("tail_resume_refused"),
            "read_again_after_a_change": counter("tail_changed_during_read_again"),
            "records_quarantined": counter("tail_quarantined_records"),
        }),
    );
    out.insert(
        "behind".into(),
        json!({
            "turns_behind": behind.turns,
            "times_behind": behind.times,
            "largest_bytes_behind": behind.largest_bytes,
            "largest_oldest_unread_s": behind.largest_age_ms / 1000,
            "turns_over_lag_bound": behind.turns_over_bound,
            "longest_over_lag_bound_s": behind.longest_over_bound_ms / 1000,
            "first_caught_up_after_s": behind.caught_up_after_ms.map(|ms| ms / 1000),
        }),
    );
    out.insert(
        "failing".into(),
        json!({
            "any": if failing.turns > 0 { "yes" } else { "no" },
            "turns_failing": failing.turns,
            "times_turned_failing": failing.times,
            "statuses": by_name(&failing.statuses),
            "gaps": counter("gaps_tail"),
        }),
    );
    out.insert(
        "groups".into(),
        json!({
            "closed_by": J::Object(closed_by),
            "carried_across_rotation": counter("audit_exec_carried_across_rotation"),
            "incomplete_events": sent.incomplete,
            "incomplete_counter": counter("audit_exec_incomplete"),
            "evicted": counter("audit_exec_evicted"),
            "late_components": sent.late,
            "events_that_would_be_sent": sent.events,
            "summaries": sent.summaries,
            "stop_summaries": stop_summaries,
            "events_sent_twice": sent.twice,
            "other_events": sent.other,
        }),
    );
    out.insert(
        "agent".into(),
        json!({
            "processor_seconds": ((user + system) * 100.0).round() / 100.0,
            "processor_seconds_user": (user * 100.0).round() / 100.0,
            "processor_seconds_system": (system * 100.0).round() / 100.0,
            "processor_share_of_one_core": ((user + system) / begun.elapsed().as_secs_f64().max(1.0) * 1000.0).round() / 1000.0,
            "peak_resident_kib": peak_rss_kib(),
            "state_bytes": state_bytes,
        }),
    );
    let verdict = json!({
        "failing": if failing.turns > 0 { "yes" } else { "no" },
        "first_failing_status": failing.first.unwrap_or("none"),
    });
    drop(sup);
    drop(watch);
    tmp.close().map_err(|_| "tmp_remove")?;
    Ok((verdict, J::Object(out)))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || -> ! {
        eprintln!("usage: audit_live <minutes 1..=240> <audit log> [<coalesce_seconds: 0 or 60..3600>]");
        eprintln!("       audit_live --self-test <minutes 1..=240>");
        std::process::exit(2);
    };
    let minutes = |s: &str| s.parse::<u64>().ok().filter(|m| (1..=240).contains(m)).unwrap_or_else(|| usage());
    let (m, log, coalesce) = match args.as_slice() {
        [flag, m] if flag == "--self-test" => (minutes(m), None, 0),
        [m, log] => (minutes(m), Some(PathBuf::from(log)), 0),
        [m, log, c] => {
            let c = c.parse::<u32>().ok().filter(|c| *c == 0 || (60..=3600).contains(c)).unwrap_or_else(|| usage());
            (minutes(m), Some(PathBuf::from(log)), c)
        }
        _ => usage(),
    };
    match run(m, log, coalesce) {
        Ok((verdict, report)) => {
            let rest = serde_json::to_string_pretty(&report).unwrap_or_default();
            let body = rest.strip_prefix('{').unwrap_or(&rest);
            println!("{{\n  \"verdict\": {verdict},{body}");
        }
        Err(code) => {
            eprintln!("audit_live: {code}");
            std::process::exit(1);
        }
    }
}
