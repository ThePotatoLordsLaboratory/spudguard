//! Synthetic resource sample for the three native collectors.
//!
//! Runs only with `SPUD_SAMPLE=<seconds>` in the environment (otherwise it
//! returns immediately), one supervisor tick per real second, with synthetic
//! event rates against a fake `journalctl` stand-in, a synthetic audit log and
//! a temp-directory FIM tree. It prints one `SYNTHETIC_SAMPLE` line and asserts
//! only liveness. The numbers describe THIS process (test harness included) in
//! whatever profile cargo built; they are not a production measurement.
#![forbid(unsafe_code)]
use spud_agent::{
    clock::SystemClock,
    fim_watch::{FimPack, PackConfig, RootKind, RootSpec},
    journal::NativeJournalReader,
    journal_helper::{HelperConfig, Initial, JournalHelper},
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
};
use std::{
    collections::BTreeMap,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const SCRIPT: &str = r#"#!/bin/sh
PATH=/usr/bin:/bin; export PATH
D=$(dirname "$0")
cf=""; cur=""; lines=""
for a in "$@"; do case "$a" in
  --cursor-file=*) cf="${a#--cursor-file=}";;
  --cursor=*) cur="${a#--cursor=}";;
  --lines=*) lines="${a#--lines=}";;
esac; done
J="$D/journal.jsonl"
min=-1
if [ -n "$cur" ]; then min=$(printf '%s' "$cur" | sed -n 's/.*i=\([0-9][0-9]*\).*/\1/p')
elif [ -n "$cf" ] && [ -s "$cf" ]; then n=$(sed -n 's/.*i=\([0-9][0-9]*\).*/\1/p' "$cf"); min=$((n+1))
elif [ "$lines" = "all" ]; then min=0; fi
if [ "$min" -ge 0 ]; then awk -v min="$min" '{ if (match($0,/i=[0-9]+/)) { n=substr($0,RSTART+2,RLENGTH-2)+0 } if (n>=min) { print; fflush() } }' "$J"; fi
exec tail -n 0 -f "$J"
"#;

fn status_kb(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or(0)
}
/// (self ticks, children ticks) from /proc/self/stat.
fn cpu_ticks() -> (u64, u64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after = stat.rsplit_once(')').map(|x| x.1).unwrap_or_default();
    let f: Vec<u64> = after.split_whitespace().skip(11).take(4).filter_map(|v| v.parse().ok()).collect();
    (f.first().copied().unwrap_or(0) + f.get(1).copied().unwrap_or(0), f.get(2).copied().unwrap_or(0) + f.get(3).copied().unwrap_or(0))
}
fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02X}")).collect()
}

#[test]
fn synthetic_resource_sample() {
    let Some(seconds) = std::env::var("SPUD_SAMPLE").ok().and_then(|v| v.parse::<u64>().ok()) else { return };
    let state = private();
    let tree = private();
    let fake = private();
    let script = fake.path().join("journalctl");
    std::fs::write(&script, SCRIPT).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(fake.path().join("journal.jsonl"), "").unwrap();
    let audit_log = tree.path().join("audit.log");
    std::fs::write(&audit_log, "").unwrap();
    std::fs::set_permissions(&audit_log, std::fs::Permissions::from_mode(0o600)).unwrap();
    let fim_root = tree.path().join("persist");
    std::fs::create_dir_all(fim_root.join("sub")).unwrap();
    for i in 0..40 {
        std::fs::write(fim_root.join(format!("unit{i}.conf")), format!("v0 {i}")).unwrap();
    }

    let source = |id: &str, kind: Kind, path: Option<&Path>, boot: &str| SourceConfig {
        argv_mode: Default::default(),
        id: id.into(),
        expected_uid: if kind == Kind::AuditExec { spud_store::fs::current_uid() } else { 0 },
        kind,
        path: path.map(Into::into),
        boot_id: boot.into(),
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
    };
    let config = Config {
        state_dir: state.path().into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![
            source("audit", Kind::AuditExec, Some(&audit_log), "boot0"),
            source("fim", Kind::FimExtended, None, ""),
            source("journal", Kind::NativeJournal, None, ""),
        ],
        tick_ms: 1000,
        max_records: 16,
        max_bytes: 256 * 1024,
        turn: Default::default(),
        spool: Default::default(),
        blackbox: None,
        keep_local: Vec::new(),
        config_sha256: "03".repeat(32),
        uplink: None,
    };
    let rss_before = status_kb("VmRSS:");
    let mut helper_cfg = HelperConfig::production(state.path().join("journal-helper"));
    helper_cfg.journalctl = script;
    helper_cfg.initial = Initial::Retained;
    helper_cfg.files = None;
    let helper = JournalHelper::new(helper_cfg, "journal", Arc::new(SystemClock::default())).unwrap();
    let mut readers: BTreeMap<String, Box<dyn NativeJournalReader>> = BTreeMap::new();
    readers.insert("journal".into(), Box::new(helper));
    let mut pack_cfg = PackConfig::new(&"02".repeat(32));
    pack_cfg.scan_batch = 16;
    let pack = FimPack::new(
        pack_cfg,
        vec![RootSpec {
            id: "persist".into(),
            group: "systemd",
            path: fim_root.clone(),
            kind: RootKind::Dir { max_depth: 2 },
            hash: true,
            account: false,
        }],
    )
    .unwrap();
    let now_ms = || i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap();
    let mut s = Supervisor::open(config, now_ms(), readers).unwrap().with_fim_pack("fim", pack).unwrap();

    let (cpu0, child0) = cpu_ticks();
    let wall0 = Instant::now();
    let (mut j_seq, mut a_serial) = (0u64, 0u64);
    let mut journal = std::fs::OpenOptions::new().append(true).open(fake.path().join("journal.jsonl")).unwrap();
    let mut audit = std::fs::OpenOptions::new().append(true).open(&audit_log).unwrap();
    let cancel = Cancellation::default();
    for second in 0..seconds {
        let t0 = Instant::now();
        // ~20 journal records/s: a mix of verified, forged-claim and unrelated.
        let now_us = now_ms() * 1000;
        for _ in 0..20 {
            j_seq += 1;
            let (comm, exe, uid, ident) = match j_seq % 4 {
                0 => ("sudo", "/usr/bin/sudo", 0, "sudo"),
                1 => ("sshd", "/usr/sbin/sshd", 0, "sshd"),
                2 => ("logger", "/usr/bin/logger", 1000, "sudo"),
                _ => ("bash", "/usr/bin/bash", 0, "bash"),
            };
            writeln!(
                journal,
                r#"{{"__CURSOR":"s=fake;i={j_seq};b=1;m=1;t=1;x=1","_BOOT_ID":"boot0","__REALTIME_TIMESTAMP":"{now_us}","_COMM":"{comm}","_EXE":"{exe}","_UID":"{uid}","_SYSTEMD_UNIT":"ssh.service","SYSLOG_IDENTIFIER":"{ident}","MESSAGE":"synthetic"}}"#
            )
            .unwrap();
        }
        // ~5 execve groups/s (7 records each) with a secret-bearing argument.
        for _ in 0..5 {
            a_serial += 1;
            let n = a_serial;
            let argv = ["curl", "-u", "user:hunter2", "https://example.org/x"];
            let rows = [
                format!("type=SYSCALL msg=audit(1700000000.000:{n}): arch=c000003e syscall=59 success=yes exit=0 items=2 ppid=1 pid={n} auid=1000 uid=0 gid=0 euid=0 tty=pts0 ses=3 comm=\"curl\" exe=\"/usr/bin/curl\" key=\"exec\""),
                format!("type=EXECVE msg=audit(1700000000.000:{n}): argc=4 a0=\"curl\" a1=\"-u\" a2=\"user:hunter2\" a3=\"https://example.org/x\""),
                format!("type=CWD msg=audit(1700000000.000:{n}): cwd=\"/root\""),
                format!("type=PATH msg=audit(1700000000.000:{n}): item=0 name=\"/usr/bin/curl\" inode=77 dev=fd:01 mode=0100755 ouid=0 ogid=0 nametype=NORMAL"),
                format!("type=PATH msg=audit(1700000000.000:{n}): item=1 name=\"/lib64/ld-linux-x86-64.so.2\" inode=78 dev=fd:01 mode=0100755 ouid=0 ogid=0 nametype=NORMAL"),
                format!("type=PROCTITLE msg=audit(1700000000.000:{n}): proctitle={}", hex(&argv.join("\u{0}"))),
                format!("type=EOE msg=audit(1700000000.000:{n}): "),
            ];
            for r in rows {
                writeln!(audit, "{r}").unwrap();
            }
        }
        // ~6 FIM changes/s: rewrite five unit files and add/remove one.
        for k in 0..5 {
            let i = (second as usize * 5 + k) % 40;
            std::fs::write(fim_root.join(format!("unit{i}.conf")), format!("v{second} {i}")).unwrap();
        }
        let extra = fim_root.join("sub").join(format!("tmp{}", second % 3));
        if second % 2 == 0 {
            std::fs::write(&extra, b"x").unwrap();
        } else {
            let _ = std::fs::remove_file(&extra);
        }
        s.tick(now_ms(), &cancel).unwrap();
        let spent = t0.elapsed();
        std::thread::sleep(Duration::from_secs(1).saturating_sub(spent));
    }
    let wall = wall0.elapsed().as_secs_f64();
    let (cpu1, child1) = cpu_ticks();
    let count = |src: &str| -> i64 {
        s.db().query_row("SELECT count(*) FROM spool WHERE source=?1", [src], |r| r.get(0)).unwrap()
    };
    let (jn, au, fi) = (count("journal"), count("audit"), count("fim"));
    let spool_bytes: i64 = s.db().query_row("SELECT coalesce(sum(bytes),0) FROM spool", [], |r| r.get(0)).unwrap();
    let threads: u64 = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    // CLK_TCK is 100 on Linux/x86-64; `getconf CLK_TCK` is not callable without unsafe.
    let cpu_s = (cpu1 - cpu0) as f64 / 100.0;
    let child_s = (child1.saturating_sub(child0)) as f64 / 100.0;
    println!(
        "SYNTHETIC_SAMPLE seconds={seconds} wall_s={wall:.1} profile={} rss_before_kb={rss_before} rss_end_kb={} rss_peak_hwm_kb={} rss_delta_kb={} \
         threads={threads} cpu_self_s={cpu_s:.2} cpu_self_pct={:.2} cpu_children_s={child_s:.2} events journal={jn} audit={au} fim={fi} spool_bytes={spool_bytes}",
        if cfg!(debug_assertions) { "debug" } else { "release" },
        status_kb("VmRSS:"),
        status_kb("VmHWM:"),
        status_kb("VmRSS:").saturating_sub(rss_before),
        100.0 * cpu_s / wall,
    );
    assert!(jn > 0 && au > 0 && fi > 0, "every collector produced events: {jn} {au} {fi}");
    let secrets: i64 = s
        .db()
        .query_row("SELECT count(*) FROM spool WHERE instr(body, 'hunter2')>0 OR instr(body, 'synthetic')>0", [], |r| r.get(0))
        .unwrap();
    assert_eq!(secrets, 0, "no argv secret or journal message text reached the spool");
}
