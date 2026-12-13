//! Local measurement of `coalesce_seconds` on a busy machine's audit log.
//!
//! Drives the agent's own supervisor in this process over a synthetic audit log:
//! `SPUD_RATE` commands a second (default 9) drawn from `SPUD_IDENTITIES`
//! command identities (default 30: different programs and arguments, run as
//! root by services, with varying process ids), for `SPUD_SECS` seconds of
//! simulated time (default 3600). The supervisor turns once per simulated
//! second, exactly as in service mode, with real state-database commits; the
//! clock is simulated, so an hour runs in far less. Every 10 s the spool is
//! acknowledged through the agent's own spool API (a stand-in for a reachable
//! manager), counting what was sent. `SPUD_COALESCE_SECONDS` (default 0 = off)
//! is the option under test. At the end the agent stops cleanly (the open
//! windows are summarized) and the spool is drained once more.
//!
//! The log is written the way the audit daemon writes its file: no `EOE`
//! record, `PROCTITLE` last in every system call group, the enriched format (a
//! second part after a group-separator byte with resolved names), time stamps
//! rising through each second. `SPUD_EOE=1` adds an `EOE` after every system
//! call group instead (the kernel's own stream), to show that feed still works.
//!
//! `SPUD_SHAPE=mixed` writes instead an hour shaped like a busy real machine
//! (shapes only, every value made up): `SPUD_RATE` commands a second (default 5
//! for this shape), about 85% of them inside short SSH sessions (one starts every
//! 4 s, lasts 6 s, has a fresh session number, from 8 accounts and 4 addresses)
//! and the rest run by root services; about 690 command identities once the
//! session number is ignored (8 accounts x 56 commands, 40 root commands, and one
//! root command whose path argument holds a changing number, every 18 s); about 2%
//! of the root commands run a program with file capabilities (a `BPRM_FCAPS` record
//! after the `SYSCALL`). Per hour also: 900 logins, each the kernel's `LOGIN,
//! SYSCALL, PROCTITLE` group, with 900 each of `USER_ACCT`, `CRED_ACQ`,
//! `USER_START`, and at the end `USER_END`, `CRED_DISP`; 930 each of
//! `SERVICE_START` and `SERVICE_STOP` from 40 units; 1,000 `BPF` records written
//! alone (as the kernel does when no audit rule covers the call; with
//! `SPUD_BPF_CALL=1` each with its call's `SYSCALL, PROCTITLE`); 2,600 other
//! system call groups (`SYSCALL, CWD, PATH, PROCTITLE`) from 20 shapes; and 6
//! groups that must be sent in full: two failed commands, a failed account check,
//! a failed login, a failed file open and an account change. Like a real log:
//! about 2.4% of the groups have their records interleaved with the next group's,
//! one in 1,000 is spread over the next second's records, about one in 500 has a
//! time stamp 90 ms earlier than the group before it and one in 2,500 a smaller
//! serial, and the file begins with the last record of a group whose other
//! records are not in it (an orphan `PROCTITLE`).
//!
//! `SPUD_SHAPE=real` is the mixed shape at the rates measured on a real machine's
//! 45-minute log (shapes and rates only; every value made up): `SPUD_RATE` default
//! 7, 6 accounts with 30 command shapes each, the numbered root command once a
//! minute, a burst of 30 root commands at the start of every minute, a login every
//! 5 s (12 a minute); failed execs of programs looked up along `PATH` (exit -2, no
//! `EXECVE` record) about 45 a minute, mostly from five root jobs run through `env`
//! trying three directories, some from the sessions' shells; five scheduled sudo
//! jobs, each run a `USER_CMD` and a `CRED_REFR` written alone, about 7 a minute of
//! each; about 2.4% of the groups with their later records written after up to 270
//! lines of other groups (within 1.5 s of their own time stamp), about 0.9% of the
//! groups stamped up to 90 ms earlier than the group before, and the log rotated
//! (renamed, a new file started) every 12 minutes in the middle of a second, so
//! that groups straddle the rotation. Three more groups must come in full: a
//! failed exec with "permission denied", one with "operation not permitted" and a
//! failed sudo command. `SPUD_ROTATE_SECS` sets the rotation period (0: never; the
//! default is 720 for this shape and 0 otherwise).
//!
//! `SPUD_WRITE_LOG=<path>` writes the log to a new file at that path (mode 0600)
//! and exits without running the agent, for `examples/audit_replay.rs`; with
//! rotation, to `<path>.1`, `<path>.2`, ... oldest first, one file per period.
//!
//! Prints: groups written, events sent (full audit records, summaries,
//! others), per kind, whether every group is accounted for and every failure
//! came in full, the groups closed by each rule, processor time of this process
//! (user + system, from /proc), its peak resident memory (VmHWM) and the state
//! database size. Run each setting in its own process so the memory peaks are
//! separate. `TMPDIR` chooses where the state lives (use a real disk). Synthetic
//! data only; nothing outside the temporary directory (and the log file asked
//! for) is read or written.
#![forbid(unsafe_code)]
use std::{io::Write, os::unix::fs::PermissionsExt};

fn env_u64(name: &str, default: u64, min: u64, max: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default).clamp(min, max)
}
fn env_on(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1")
}
fn cpu_seconds() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").expect("stat");
    let rest = stat.rsplit(')').next().expect("stat");
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ticks: u64 = f.get(11).and_then(|v| v.parse().ok()).unwrap_or(0) + f.get(12).and_then(|v| v.parse().ok()).unwrap_or(0);
    ticks as f64 / 100.0
}
fn peak_rss_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("status");
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// The stand-in for a group's `msg=audit(SECONDS.MS:SERIAL)` stamp until it is placed.
const STAMP: &str = "@STAMP@";

/// One group's records, with [`STAMP`] in place of the time stamp.
#[derive(Clone)]
struct Group {
    lines: Vec<String>,
    /// A system call group (an `EOE` follows it in the kernel's own stream).
    call: bool,
}
fn group(text: String, call: bool) -> Group {
    Group { lines: text.lines().map(str::to_owned).collect(), call }
}

/// Places groups in a file the way the audit daemon writes them.
struct Writer {
    serial: u64,
    seed: u64,
    eoe: bool,
    /// A group's later records, written after the next second's records.
    carried: Vec<String>,
    /// The first group of the file still to be cut (its first records are not written).
    orphan: bool,
    /// The real shape (`SPUD_SHAPE=real`): long spreads instead of the adjacent interleave.
    real: bool,
    /// Records held back: (released once this many lines have been written, time stamp
    /// of their group in ms, the records).
    spread: Vec<(u64, u64, Vec<String>)>,
    /// Lines written so far.
    emitted: u64,
}
impl Writer {
    fn rand(&mut self, m: u64) -> u64 {
        self.seed = self.seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.seed >> 33) % m
    }
    /// The records of second `sec`: time stamps rising through the second, then the
    /// small disorders of a real log, then the enriched part on every line.
    fn second(&mut self, sec: u64, groups: Vec<Group>) -> String {
        let n = groups.len().max(1) as u64;
        let mut placed: Vec<(u64, Vec<String>)> = Vec::new();
        let mut stamps: Vec<(u64, u64)> = Vec::new();
        for i in 0..groups.len() as u64 {
            self.serial += 1;
            let mut ms = (1_800_000_000 + sec) * 1000 + i * 1000 / n;
            if self.real {
                if self.rand(1000) < 9 {
                    // A call that started earlier but ended later: up to 90 ms earlier.
                    ms = ms.saturating_sub(1 + self.rand(90));
                }
            } else if self.rand(500) == 0 {
                // A call that started earlier but ended later: an earlier time stamp.
                ms = ms.saturating_sub(90);
            }
            stamps.push((ms, self.serial));
        }
        for i in 1..stamps.len() {
            if self.rand(2500) == 0 {
                // Written out of serial order.
                stamps.swap(i - 1, i);
            }
        }
        for (g, (ms, serial)) in groups.into_iter().zip(stamps) {
            let stamp = format!("{}.{:03}:{serial}", ms / 1000, ms % 1000);
            let mut lines: Vec<String> = g.lines.iter().map(|l| l.replace(STAMP, &stamp)).collect();
            if self.eoe && g.call {
                lines.push(format!("type=EOE msg=audit({stamp}): "));
            }
            if std::mem::take(&mut self.orphan) {
                // The file begins with the last record of a group cut off before it.
                lines.drain(..lines.len().saturating_sub(1));
            }
            placed.push((ms, lines));
        }
        if self.real {
            return enriched(self.spread_out(placed));
        }
        let mut placed: Vec<Vec<String>> = placed.into_iter().map(|(_, l)| l).collect();
        let mut out: Vec<String> = Vec::new();
        let mut i = 0;
        let mut carry = Vec::new();
        while i < placed.len() {
            let roll = self.rand(1000);
            if roll < 24 && i + 1 < placed.len() && placed[i].len() > 1 {
                // Two groups' records interleaved.
                let (a, b) = (placed[i].clone(), placed[i + 1].clone());
                for k in 0..a.len().max(b.len()) {
                    out.extend(a.get(k).cloned());
                    out.extend(b.get(k).cloned());
                }
                i += 2;
                continue;
            }
            if roll == 24 && placed[i].len() > 1 && carry.is_empty() {
                // One group spread over the next second's records.
                out.push(placed[i][0].clone());
                carry = placed[i][1..].to_vec();
                i += 1;
                continue;
            }
            out.append(&mut placed[i]);
            i += 1;
        }
        let earlier = std::mem::replace(&mut self.carried, carry);
        // The group carried from the second before ends after this second's first records.
        let at = out.len().min(40);
        out.splice(at..at, earlier);
        enriched(out)
    }
    /// The real shape: about 2.4% of the groups have their later records written after
    /// up to 270 lines of other groups, but within 1.5 s of their own time stamp (a
    /// long span happens in a burst, as on a real machine).
    fn spread_out(&mut self, placed: Vec<(u64, Vec<String>)>) -> Vec<String> {
        let mut out = Vec::new();
        for (ms, mut lines) in placed {
            if lines.len() > 1 && self.rand(1000) < 24 {
                let cut = 1 + self.rand(lines.len() as u64 - 1) as usize;
                let rest = lines.split_off(cut);
                let after = 1 + self.rand(270);
                for l in lines {
                    self.push(&mut out, l, ms);
                }
                self.spread.push((self.emitted + after, ms, rest));
            } else {
                for l in lines {
                    self.push(&mut out, l, ms);
                }
            }
        }
        out
    }
    /// One line of a group stamped `ms`, then every held-back record now due.
    fn push(&mut self, out: &mut Vec<String>, line: String, ms: u64) {
        out.push(line);
        self.emitted += 1;
        while let Some(i) = self.spread.iter().position(|(due, at, _)| *due <= self.emitted || at + 1500 <= ms) {
            let (_, _, rest) = self.spread.remove(i);
            for l in rest {
                out.push(l);
                self.emitted += 1;
            }
        }
    }
    /// The records still carried at the end of the log.
    fn flush(&mut self) -> String {
        let mut rest = std::mem::take(&mut self.carried);
        for (_, _, lines) in std::mem::take(&mut self.spread) {
            rest.extend(lines);
        }
        enriched(rest)
    }
}
/// Lines in the enriched format: the resolved names after a group-separator byte.
fn enriched(lines: Vec<String>) -> String {
    let mut text = String::new();
    for l in lines {
        let (kind, _) = l.split_once(' ').unwrap_or((&l, ""));
        text.push_str(&l);
        text.push('\u{1d}');
        text.push_str(&format!("ARCH=x86_64 {} UID=\"root\" AUID=\"unset\"\n", kind.replace("type=", "TYPE=")));
    }
    text
}

/// One exec group of identity `id` (process id `pid`).
fn command(id: u64, pid: u64) -> Group {
    let prog = format!("/usr/lib/example/svc{}", id % 10);
    let arg = format!("--job{}", id / 10);
    group(
        format!(
            "type=SYSCALL msg=audit({STAMP}): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=2 ppid=1 pid={pid} auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm=\"svc{}\" exe=\"{prog}\" subj=unconfined key=\"exec\"\n\
             type=EXECVE msg=audit({STAMP}): argc=3 a0=\"svc{}\" a1=\"{arg}\" a2=\"/var/lib/example/state\"\n\
             type=CWD msg=audit({STAMP}): cwd=\"/\"\n\
             type=PATH msg=audit({STAMP}): item=0 name=\"{prog}\" inode={} dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0\n\
             type=PATH msg=audit({STAMP}): item=1 name=\"/lib64/ld-linux-x86-64.so.2\" inode=77 dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0\n\
             type=PROCTITLE msg=audit({STAMP}): proctitle=737663002D2D6A6F6200\n",
            id % 10,
            id % 10,
            1000 + id % 10
        ),
        true,
    )
}

/// The kinds a group is reported under.
const KIND_COUNT: usize = 9;
const KINDS: [&str; KIND_COUNT] = ["command", "syscall", "bpf", "session", "unit", "login", "other", "exec_miss", "sudo"];
/// `exec`: an exec system call (a group of it without `EXECVE` is a failed exec).
fn kind_of(types: &[&str], exec: bool) -> usize {
    let has = |p: &str| types.iter().any(|t| t.starts_with(p));
    if has("LOGIN") {
        5
    } else if has("EXECVE") {
        0
    } else if has("BPF") {
        2
    } else if has("SYSCALL") && exec {
        7
    } else if has("SYSCALL") {
        1
    } else if has("USER_CMD") || has("CRED_REFR") {
        8
    } else if has("USER_START") || has("USER_END") || has("USER_ACCT") || has("CRED_") {
        3
    } else if has("SERVICE_") {
        4
    } else {
        6
    }
}

#[derive(Default, Debug)]
struct Sent {
    full: u64,
    summaries: u64,
    repeats: u64,
    other: u64,
    /// Per kind: full events, summaries, groups counted in them.
    by_kind: [(u64, u64, u64); KIND_COUNT],
    /// Full events that report a failure or an account change.
    failures_full: u64,
    /// Full events that are not a complete group.
    incomplete: u64,
    late: u64,
    /// Full events that are the rest of a call whose leading record went alone.
    after_lead: u64,
}

/// The shaped hour (see the module comment), one simulated second at a time.
struct Mixed {
    ses: u32,
    /// Active sessions: (session number, account, ends at second).
    active: Vec<(u32, u64, u64)>,
    started: u64,
    numeric: u64,
    bpf_call: bool,
    rate: u64,
    /// The real shape (`SPUD_SHAPE=real`, see the module comment).
    real: bool,
    /// Groups written that must be sent in full (failures and the account change).
    must_full: u64,
}
impl Mixed {
    fn second(&mut self, sec: u64, seed: &mut u64, written: &mut [u64; KIND_COUNT]) -> Vec<Group> {
        let mut out = Vec::new();
        let mut rand = |m: u64| {
            *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (*seed >> 33) % m
        };
        let login = |kind: &str, acct: u64, ses: u32, res: &str| {
            let addr = format!("192.0.2.{}", 10 + acct % 4);
            let auid = if ses == u32::MAX { u32::MAX } else { 2001 + acct as u32 };
            group(format!("type={kind} msg=audit({STAMP}): pid={} uid=0 auid={auid} ses={ses} subj=unconfined msg='op=PAM:session acct=\"svc{acct}\" exe=\"/usr/sbin/sshd\" hostname={addr} addr={addr} terminal=ssh res={res}'\n", 10_000 + sec % 20_000), false)
        };
        // Sessions: one starts every 4 s (real shape: 5 s) and lasts 6 s.
        let (period, accounts, shapes, numeric_every) = if self.real { (5, 6, 30, 60) } else { (4, 8, 56, 18) };
        if sec.is_multiple_of(period) {
            self.ses += 1;
            let acct = self.started % accounts;
            self.started += 1;
            self.active.push((self.ses, acct, sec + 6));
            for kind in ["USER_ACCT", "CRED_ACQ"] {
                out.push(login(kind, acct, u32::MAX, "success"));
                written[3] += 1;
            }
            // The kernel's record of the login id being set, inside sshd's write.
            let auid = 2001 + acct as u32;
            out.push(group(format!(
                "type=LOGIN msg=audit({STAMP}): pid={0} uid=0 subj=unconfined old-auid=4294967295 auid={auid} tty=(none) old-ses=4294967295 ses={1} res=1\n\
                 type=SYSCALL msg=audit({STAMP}): arch=c000003e syscall=1 success=yes exit=4 a0=7 a1=7ffd a2=4 a3=0 items=0 ppid=500 pid={0} auid={auid} uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses={1} comm=\"sshd\" exe=\"/usr/sbin/sshd\" subj=unconfined key=(null)\n\
                 type=PROCTITLE msg=audit({STAMP}): proctitle=737368643A20737663\n",
                10_000 + sec % 20_000,
                self.ses
            ), true));
            written[5] += 1;
            out.push(login("USER_START", acct, self.ses, "success"));
            written[3] += 1;
        }
        let ended: Vec<_> = self.active.iter().filter(|a| a.2 <= sec).copied().collect();
        self.active.retain(|a| a.2 > sec);
        for (ses, acct, _) in ended {
            for kind in ["USER_END", "CRED_DISP"] {
                out.push(login(kind, acct, ses, "success"));
                written[3] += 1;
            }
        }
        // Commands.
        for i in 0..self.rate {
            let pid = 20_000 + (sec * 7 + i) % 30_000;
            let (uid, ses, prog, arg) = if i == 0 && sec.is_multiple_of(numeric_every) {
                self.numeric += 1;
                (0, u32::MAX, "/usr/lib/example/report".to_owned(), format!("/run/example/job/{}", 7_000_000 + self.numeric * 13))
            } else if rand(100) < 85 && !self.active.is_empty() {
                let (ses, acct, _) = self.active[rand(self.active.len() as u64) as usize];
                let shape = rand(shapes);
                (2001 + acct as u32, ses, format!("/usr/bin/tool{}", shape % 14), format!("--mode{}", shape / 14))
            } else if rand(100) < 13 {
                // A program with file capabilities.
                (0, u32::MAX, "/usr/bin/pinger".to_owned(), format!("--target{}", rand(2)))
            } else {
                let shape = rand(40);
                (0, u32::MAX, format!("/usr/lib/example/svc{}", shape % 10), format!("--job{}", shape / 10))
            };
            out.push(command_as(&prog, &arg, uid, ses, pid, true));
            written[0] += 1;
        }
        // Units, bpf loads and other system calls, spread over the hour.
        let due = |per_hour: u64| (sec + 1) * per_hour / 3600 - sec * per_hour / 3600;
        if self.real {
            // A scheduled burst at the start of every minute: 30 root commands at once.
            if sec.is_multiple_of(60) {
                for k in 0..30u64 {
                    let shape = rand(40);
                    let prog = format!("/usr/lib/example/svc{}", shape % 10);
                    out.push(command_as(&prog, &format!("--job{}", shape / 10), 0, u32::MAX, 40_000 + (sec + k) % 20_000, true));
                    written[0] += 1;
                }
            }
            // Programs looked up along PATH: the misses before the directory that has
            // them (about 45 a minute), mostly from a few root jobs run through `env`,
            // some from the shells of the sessions.
            for _ in 0..due(2700) {
                let pid = 60_000 + sec % 20_000;
                if rand(100) < 15 && !self.active.is_empty() {
                    let (ses, acct, _) = self.active[rand(self.active.len() as u64) as usize];
                    let uid = 2001 + acct as u32;
                    out.push(exec_miss("bash", "/usr/bin/bash", &format!("/usr/local/bin/tool{}", rand(4)), uid, uid, ses, pid, -2));
                } else {
                    let dir = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin"][rand(3) as usize];
                    out.push(exec_miss("env", "/usr/bin/env", &format!("{dir}/jobtool{}", rand(5)), 0, u32::MAX, u32::MAX, pid, -2));
                }
                written[7] += 1;
            }
            // Five scheduled sudo jobs: each run writes a USER_CMD and a CRED_REFR,
            // each on its own (about 7 a minute of each).
            for _ in 0..due(420) {
                let job = rand(5);
                out.push(sudo_cmd(job, 70_000 + sec % 20_000, "success"));
                out.push(cred_refr(70_000 + sec % 20_000));
                written[8] += 2;
            }
        }
        for _ in 0..due(930) {
            let unit = format!("example-{}.service", rand(40));
            for kind in ["SERVICE_START", "SERVICE_STOP"] {
                out.push(group(format!("type={kind} msg=audit({STAMP}): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=unconfined msg='unit={unit} comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'\n"), false));
                written[4] += 1;
            }
        }
        for _ in 0..due(1000) {
            let mut text = format!("type=BPF msg=audit({STAMP}): prog-id={} op=LOAD\n", 40 + sec);
            if self.bpf_call {
                text += &format!("type=SYSCALL msg=audit({STAMP}): arch=c000003e syscall=321 success=yes exit=9 a0=5 a1=7ffd a2=90 a3=0 items=0 ppid=0 pid=1 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" subj=unconfined key=(null)\ntype=PROCTITLE msg=audit({STAMP}): proctitle=2F7362696E2F696E6974\n");
            }
            out.push(group(text, self.bpf_call));
            written[2] += 1;
        }
        for _ in 0..due(2600) {
            let shape = rand(20);
            out.push(watched(shape, 30_000 + sec % 20_000, true));
            written[1] += 1;
        }
        // The groups that must come in full.
        match sec {
            600 | 3300 => {
                out.push(command_as("/usr/bin/su", "--login", 2001, self.ses, 999, false));
                written[0] += 1;
                self.must_full += 1;
            }
            1200 => {
                let mut g = login("USER_ACCT", 9, u32::MAX, "failed");
                g.lines = g.lines.iter().map(|l| l.replace("192.0.2.11", "198.51.100.7")).collect();
                out.push(g);
                written[3] += 1;
                self.must_full += 1;
            }
            1800 => {
                out.push(watched(3, 4242, false));
                written[1] += 1;
                self.must_full += 1;
            }
            2400 => {
                let mut g = login("USER_LOGIN", 9, u32::MAX, "failed");
                g.lines = g.lines.iter().map(|l| l.replace("192.0.2.11", "198.51.100.7")).collect();
                out.push(g);
                written[6] += 1;
                self.must_full += 1;
            }
            900 if self.real => {
                // Permission denied: never counted.
                out.push(exec_miss("bash", "/usr/bin/bash", "/srv/example/private/run", 2001, 2001, self.ses, 4343, -13));
                written[7] += 1;
                self.must_full += 1;
            }
            1500 if self.real => {
                // A miss with another exit code (operation not permitted): never counted.
                out.push(exec_miss("env", "/usr/bin/env", "/usr/local/sbin/jobtool1", 0, u32::MAX, u32::MAX, 4344, -1));
                written[7] += 1;
                self.must_full += 1;
            }
            2100 if self.real => {
                out.push(sudo_cmd(2, 4345, "failed"));
                written[8] += 1;
                self.must_full += 1;
            }
            3000 => {
                out.push(group(format!("type=ADD_USER msg=audit({STAMP}): pid=4321 uid=0 auid=2001 ses={} subj=unconfined msg='op=adding user id=3001 exe=\"/usr/sbin/useradd\" hostname=? addr=? terminal=pts/0 res=success'\n", self.ses), false));
                written[6] += 1;
                self.must_full += 1;
            }
            _ => {}
        }
        // The records of one second come in no fixed order of kinds.
        for i in (1..out.len()).rev() {
            out.swap(i, rand(i as u64 + 1) as usize);
        }
        out
    }
}

/// One exec group, as `uid` in session `ses` (with file capabilities for `/usr/bin/pinger`).
fn command_as(prog: &str, arg: &str, uid: u32, ses: u32, pid: u64, ok: bool) -> Group {
    let comm = prog.rsplit('/').next().unwrap_or("x");
    let (success, exit) = if ok { ("yes", 0) } else { ("no", -13) };
    let fcaps = if prog == "/usr/bin/pinger" {
        format!("type=BPRM_FCAPS msg=audit({STAMP}): fver=2 fp=0000000000002000 fi=0000000000000000 fe=1 old_pp=0000000000000000 old_pi=0000000000000000 old_pe=0000000000000000 old_pa=0000000000000000 pp=0000000000002000 pi=0000000000000000 pe=0000000000002000 pa=0000000000000000 frootid=0\n")
    } else {
        String::new()
    };
    group(
        format!(
            "type=SYSCALL msg=audit({STAMP}): arch=c000003e syscall=59 success={success} exit={exit} a0=1 a1=2 a2=3 a3=0 items=2 ppid={} pid={pid} auid={} uid={uid} gid={uid} euid={uid} suid={uid} fsuid={uid} egid={uid} sgid={uid} fsgid={uid} tty=(none) ses={ses} comm=\"{comm}\" exe=\"{prog}\" subj=unconfined key=\"exec\"\n\
             {fcaps}type=EXECVE msg=audit({STAMP}): argc=2 a0=\"{comm}\" a1=\"{arg}\"\n\
             type=CWD msg=audit({STAMP}): cwd=\"/\"\n\
             type=PATH msg=audit({STAMP}): item=0 name=\"{prog}\" inode={} dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0\n\
             type=PATH msg=audit({STAMP}): item=1 name=\"/lib64/ld-linux-x86-64.so.2\" inode=77 dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0\n\
             type=PROCTITLE msg=audit({STAMP}): proctitle=746F6F6C00\n",
            pid.saturating_sub(1),
            if ses == u32::MAX { u32::MAX } else { uid },
            1000 + prog.len()
        ),
        true,
    )
}

/// One watched-file system call group of shape `shape` (20 shapes).
fn watched(shape: u64, pid: u64, ok: bool) -> Group {
    let uid = if shape < 10 { 0 } else { 33 };
    let (success, exit) = if ok { ("yes", 3) } else { ("no", -13) };
    group(
        format!(
            "type=SYSCALL msg=audit({STAMP}): arch=c000003e syscall=257 success={success} exit={exit} a0=ffffff9c a1=7ffd a2=0 a3=0 items=1 ppid=1 pid={pid} auid=4294967295 uid={uid} gid={uid} euid={uid} suid={uid} fsuid={uid} egid={uid} sgid={uid} fsgid={uid} tty=(none) ses=4294967295 comm=\"reader\" exe=\"/usr/lib/example/reader\" subj=unconfined key=\"watch\"\n\
             type=CWD msg=audit({STAMP}): cwd=\"/\"\n\
             type=PATH msg=audit({STAMP}): item=0 name=\"/etc/example/file{}\" inode={} dev=08:01 mode=0100640 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0\n\
             type=PROCTITLE msg=audit({STAMP}): proctitle=72656164657200\n",
            shape % 10,
            500 + shape % 10
        ),
        true,
    )
}

/// Whether the group's system call is `execve` (number 59 here).
fn exec_call(data: Option<&spud_proto::Value>) -> bool {
    data.and_then(|d| d.get("process")).and_then(|p| p.get("syscall")).and_then(spud_proto::Value::as_u64) == Some(59)
}

/// A failed exec (no `EXECVE` record: the kernel writes none for a call that never
/// loaded a program): `caller` (`comm`, `exe`) tried `tried` and got `exit`.
#[allow(clippy::too_many_arguments)]
fn exec_miss(comm: &str, exe: &str, tried: &str, uid: u32, auid: u32, ses: u32, pid: u64, exit: i64) -> Group {
    let title: String = format!("{exe}\0{}", tried.rsplit('/').next().unwrap_or("x")).bytes().map(|b| format!("{b:02X}")).collect();
    group(
        format!(
            "type=SYSCALL msg=audit({STAMP}): arch=c000003e syscall=59 success=no exit={exit} a0=1 a1=2 a2=3 a3=0 items=1 ppid={} pid={pid} auid={auid} uid={uid} gid={uid} euid={uid} suid={uid} fsuid={uid} egid={uid} sgid={uid} fsgid={uid} tty=(none) ses={ses} comm=\"{comm}\" exe=\"{exe}\" subj=unconfined key=\"exec\"\n\
             type=CWD msg=audit({STAMP}): cwd=\"/\"\n\
             type=PATH msg=audit({STAMP}): item=0 name=\"{tried}\" nametype=UNKNOWN cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0\n\
             type=PROCTITLE msg=audit({STAMP}): proctitle={title}\n",
            pid.saturating_sub(1)
        ),
        true,
    )
}
/// One of five scheduled sudo jobs, written alone.
fn sudo_cmd(job: u64, pid: u64, res: &str) -> Group {
    let cmd: String = format!("/usr/lib/example/job{job} --run").bytes().map(|b| format!("{b:02X}")).collect();
    group(format!("type=USER_CMD msg=audit({STAMP}): pid={pid} uid=0 auid=4294967295 ses=4294967295 subj=unconfined msg='cwd=\"/\" cmd={cmd} exe=\"/usr/bin/sudo\" terminal=? res={res}'\n"), false)
}
/// The credential refresh of a sudo run, written alone.
fn cred_refr(pid: u64) -> Group {
    group(format!("type=CRED_REFR msg=audit({STAMP}): pid={pid} uid=0 auid=4294967295 ses=4294967295 subj=unconfined msg='op=PAM:setcred grantors=pam_env,pam_unix acct=\"root\" exe=\"/usr/bin/sudo\" hostname=? addr=? terminal=? res=success'\n"), false)
}

fn types(data: Option<&spud_proto::Value>) -> Vec<&str> {
    match data.and_then(|d| d.get("record_types")) {
        Some(spud_proto::Value::Array(t)) => t.iter().filter_map(spud_proto::Value::as_str).collect(),
        _ => Vec::new(),
    }
}

fn drain(db: &spud_store::rusqlite::Connection, sent: &mut Sent) {
    let Ok(sink) = spud_agent::spool::SpoolSink::new(
        db,
        spud_wire::ids::DeviceId::parse(&"01".repeat(32)).expect("device"),
        1,
        spud_proto::Sha256Hex::parse(&"02".repeat(32)).expect("policy"),
        Default::default(),
    ) else {
        return;
    };
    for _ in 0..10_000 {
        let Ok(Some(batch)) = sink.offer(Default::default()) else { return };
        for e in &batch.events {
            let data = e.record.body.get("data");
            if e.record.source != "audit" {
                sent.other += 1;
            } else if data.and_then(|d| d.get("record")).and_then(spud_proto::Value::as_str) == Some("coalesced_summary") {
                let n = data.and_then(|d| d.get("repeat_count")).and_then(spud_proto::Value::as_u64).unwrap_or(0);
                sent.summaries += 1;
                sent.repeats += n;
                let identity = data.and_then(|d| d.get("identity"));
                let k = kind_of(&types(identity), exec_call(identity));
                sent.by_kind[k].1 += 1;
                sent.by_kind[k].2 += n;
            } else {
                sent.full += 1;
                let t = types(data);
                sent.by_kind[kind_of(&t, exec_call(data))].0 += 1;
                // A failure that must come in full: every failure but the ordinary miss of a
                // program looked up along PATH (exit -2), which is counted.
                let exit = data.and_then(|d| d.get("process")).and_then(|p| p.get("exit")).and_then(spud_proto::Value::as_i64);
                let failed = (data.and_then(|d| d.get("process")).and_then(|p| p.get("success"))
                    == Some(&spud_proto::Value::Bool(false))
                    && !(exec_call(data) && !t.contains(&"EXECVE") && exit == Some(-2)))
                    || data.and_then(|d| d.get("user_record")).and_then(|u| u.get("res")).and_then(spud_proto::Value::as_str)
                        == Some("failed")
                    || t.contains(&"ADD_USER");
                sent.failures_full += u64::from(failed);
                if data.and_then(|d| d.get("assembly_complete")) != Some(&spud_proto::Value::Bool(true)) {
                    sent.incomplete += 1;
                }
                if data.and_then(|d| d.get("completion")).and_then(spud_proto::Value::as_str) == Some("late_component") {
                    sent.late += 1;
                }
                if data.and_then(|d| d.get("after_lone_record")).is_some() {
                    sent.after_lead += 1;
                }
            }
        }
        let ack = spud_wire::msg::CommitAck {
            stream: batch.stream.clone(),
            epoch: 1,
            committed_through: batch.last_seq(),
            accepted: 0,
            duplicates: 0,
        };
        if sink.acknowledge(&ack).is_err() {
            return;
        }
    }
}

/// A second's lines cut in two at its middle line.
fn split_lines(text: &str) -> (&str, &str) {
    let n = text.lines().count() / 2;
    let at = text.match_indices('\n').nth(n.saturating_sub(1)).map_or(0, |(i, _)| i + 1);
    text.split_at(if n == 0 { 0 } else { at })
}

fn main() {
    let real = std::env::var("SPUD_SHAPE").is_ok_and(|v| v == "real");
    let mixed = real || std::env::var("SPUD_SHAPE").is_ok_and(|v| v == "mixed");
    // The log is rotated (renamed, a new file started) every this many seconds; 0: never.
    let rotate = env_u64("SPUD_ROTATE_SECS", if real { 720 } else { 0 }, 0, 86_400);
    let secs = env_u64("SPUD_SECS", 3600, 1, 86_400);
    let rate = env_u64("SPUD_RATE", if real { 7 } else if mixed { 5 } else { 9 }, 1, 100);
    let identities = env_u64("SPUD_IDENTITIES", 30, 1, 10_000);
    let coalesce = env_u64("SPUD_COALESCE_SECONDS", 0, 0, 3600);
    let write_only = std::env::var_os("SPUD_WRITE_LOG");
    let mut shaped = Mixed { ses: 100, active: Vec::new(), started: 0, numeric: 0, bpf_call: env_on("SPUD_BPF_CALL"), rate, real, must_full: 0 };
    let mut writer = Writer {
        serial: 1000,
        seed: 99,
        eoe: env_on("SPUD_EOE"),
        carried: Vec::new(),
        orphan: true,
        real,
        spread: Vec::new(),
        emitted: 0,
    };
    let mut by_kind = [0u64; KIND_COUNT];
    // The orphan at the start of the file is a group of its own (incomplete).
    by_kind[6] += 1;
    let mut seed = 12_345u64;
    let mut log_for = |sec: u64, by_kind: &mut [u64; KIND_COUNT]| -> String {
        if sec == secs {
            return writer.flush();
        }
        let groups = if mixed {
            shaped.second(sec, &mut seed, by_kind)
        } else {
            (0..rate)
                .map(|i| {
                    // A fixed pseudo-random draw, so both settings see the same log.
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                    by_kind[0] += 1;
                    command((seed >> 33) % identities, 20_000 + (sec * 13 + i) % 30_000)
                })
                .collect()
        };
        let mut groups = groups;
        if sec == 0 {
            // The group cut off by the start of the file.
            groups.insert(0, command(0, 19_999));
        }
        writer.second(sec, groups)
    };
    if let Some(path) = write_only {
        // With rotation: `<path>.1`, `<path>.2`, ... oldest first, each a new file.
        let path = std::path::PathBuf::from(path);
        let name = |n: u64| {
            if rotate == 0 {
                path.clone()
            } else {
                let mut p = path.clone().into_os_string();
                p.push(format!(".{n}"));
                std::path::PathBuf::from(p)
            }
        };
        let create = |p: &std::path::Path| {
            let f = std::fs::OpenOptions::new().write(true).create_new(true).open(p).expect("log file");
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            f
        };
        let mut files = 1;
        let mut f = create(&name(files));
        let mut records = 0usize;
        for sec in 0..=secs {
            let text = log_for(sec, &mut by_kind);
            records += text.lines().count();
            if rotate > 0 && sec > 0 && sec.is_multiple_of(rotate) {
                // The daemon rotates by size, at any record: here in the middle of this second.
                let (head, tail) = split_lines(&text);
                f.write_all(head.as_bytes()).expect("write");
                files += 1;
                f = create(&name(files));
                f.write_all(tail.as_bytes()).expect("write");
            } else {
                f.write_all(text.as_bytes()).expect("write");
            }
        }
        let groups: u64 = by_kind.iter().sum();
        println!("wrote {records} records, {groups} groups ({secs} s) in {files} file(s)");
        return;
    }
    let tmp = tempfile::Builder::new().prefix("spud-coalesce-").tempdir().expect("tmp");
    let d = tmp.path();
    std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let state = d.join("state");
    let input = d.join("input");
    for p in [&state, &input] {
        std::fs::create_dir(p).expect("mkdir");
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    let log = input.join("audit.log");
    std::fs::write(&log, b"").expect("log");
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let config = format!(
        "state_dir={state:?}\ndevice='{}'\nepoch=1\npolicy_digest='{}'\n[[sources]]\nid='exec'\nkind='audit_exec'\npath={log:?}\nexpected_uid={}\nboot_id='boot1'\ncoalesce_seconds={coalesce}\n",
        "01".repeat(32),
        "02".repeat(32),
        spud_store::fs::current_uid()
    );
    let cfg = d.join("agent.toml");
    std::fs::write(&cfg, config).expect("cfg");
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let config = spud_agent::supervisor::Config::parse(&cfg).expect("config");
    spud_agent::collectors::check(&config).expect("check");
    let start_ms: i64 = 1_800_000_000_000;
    let cpu0 = cpu_seconds();
    let mut s = spud_agent::collectors::open_supervisor(config, start_ms).expect("open");
    let watch = spud_agent::state::open_state(&state, 0).expect("state");
    let cancel = spud_agent::supervisor::Cancellation::default();
    let mut sent = Sent::default();
    let mut file = std::fs::OpenOptions::new().append(true).open(&log).expect("open log");
    let mut records = 0usize;
    for sec in 0..=secs {
        let buf = log_for(sec, &mut by_kind);
        records += buf.lines().count();
        if rotate > 0 && sec > 0 && sec.is_multiple_of(rotate) {
            // Rotated as the audit daemon does it, in the middle of this second.
            let (head, tail) = split_lines(&buf);
            file.write_all(head.as_bytes()).expect("append");
            let old = input.join("audit.log.1");
            let _ = std::fs::remove_file(&old);
            std::fs::rename(&log, &old).expect("rotate");
            file = std::fs::OpenOptions::new().append(true).create_new(true).open(&log).expect("new log");
            std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            file.write_all(tail.as_bytes()).expect("append");
        } else {
            file.write_all(buf.as_bytes()).expect("append");
        }
        // Collected at the end of the second its records were written in.
        let now = start_ms + i64::try_from(sec * 1000 + 999).expect("time");
        s.tick(now, &cancel).expect("tick");
        if sec % 10 == 9 {
            drain(&watch, &mut sent);
        }
    }
    // Let the last records assemble, then a clean stop.
    let end = start_ms + i64::try_from((secs + 1) * 1000).expect("time");
    for k in 0..5 {
        s.tick(end + k * 1000, &cancel).expect("tick");
    }
    let flushed = s.flush_coalesced(end + 5000).expect("stop");
    let cpu = cpu_seconds() - cpu0;
    drain(&watch, &mut sent);
    let left: i64 = watch.query_row("SELECT count(*) FROM spool", [], |r| r.get(0)).expect("spool");
    let db_bytes: u64 = std::fs::read_dir(&state)
        .map(|it| it.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum())
        .unwrap_or(0);
    let written: u64 = by_kind.iter().sum();
    let counted = sent.full + sent.repeats - sent.after_lead - sent.late;
    println!("spud-agent coalesce measurement (local, synthetic, simulated clock)");
    let feed = if writer.eoe { "with EOE" } else { "as the audit daemon writes it (no EOE)" };
    if mixed {
        println!(
            "workload: {secs} s shaped like a busy host, {feed} (bpf with its call: {}): {written} groups, {records} records; coalesce_seconds={coalesce}",
            shaped.bpf_call
        );
        for (k, name) in KINDS.iter().enumerate() {
            let (f, s, r) = sent.by_kind[k];
            println!("  {name}: written {}, sent {} ({f} full, {s} summaries covering {r})", by_kind[k], f + s);
        }
        println!("failures and account changes sent in full: {} of {}", sent.failures_full, shaped.must_full);
    } else {
        println!(
            "workload: {secs} s at {rate} commands/s from {identities} identities, {feed}: {written} groups, {records} records; coalesce_seconds={coalesce}"
        );
    }
    println!(
        "sent: {} audit events ({} full, {} summaries covering {} repeats), {} other (health, gaps); left in spool {left}; stop summaries {flushed}",
        sent.full + sent.summaries,
        sent.full,
        sent.summaries,
        sent.repeats,
        sent.other
    );
    println!(
        "incomplete full events: {} (the file's first record is an orphan: 1 expected); late components: {}",
        sent.incomplete, sent.late
    );
    println!(
        "groups sent in two whole parts (a LOGIN or BPF record taken as alone before its call's records came): {}",
        sent.after_lead
    );
    println!("accounted groups: {counted} of {written} (more means a group was sent again after the spool had already delivered it)");
    let closed: Vec<String> = ["proctitle", "eoe", "single", "timeout", "orphan_proctitle", "orphan_eoe", "capacity", "late_component"]
        .iter()
        .map(|r| format!("{r} {}", spud_agent::state::counter(&watch, &format!("audit_exec_closed_{r}")).unwrap_or(0)))
        .collect();
    println!("groups closed by: {}", closed.join(", "));
    for (source, tracked, untracked, summaries, repeats) in spud_agent::audit_coalesce::health_rows(&watch).unwrap_or_default() {
        println!("health {source}: tracked {tracked}, untracked {untracked}, summaries {summaries}, repeats {repeats}");
    }
    println!("cpu_seconds: {cpu:.2}  peak_rss_kib: {}  state_bytes: {db_bytes}", peak_rss_kib());
}
