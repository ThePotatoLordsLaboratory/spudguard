//! The shipped units that refresh the console's reports (`units/spudguard-*-refresh.*`): they
//! parse, are hardened, hand a failure on, and name programs and options that exist.
#![forbid(unsafe_code)]

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

const REPORTS: &str = "/var/lib/spudguard-shadow-reports";
const FAILED: &str = include_str!("../units/spudguard-report-refresh-failed@.service");

struct Refresh {
    name: &'static str,
    service: &'static str,
    timer: &'static str,
    /// The program, its subcommand, and the options the unit gives it.
    program: &'static str,
    verb: &'static str,
    options: &'static [&'static str],
    /// The console's setting for the report, and the report's file name.
    setting: &'static str,
    report: &'static str,
    reads: &'static str,
}

const REFRESHES: [Refresh; 3] = [
    Refresh {
        name: "spudguard-notification-backlog-refresh",
        service: include_str!("../units/spudguard-notification-backlog-refresh.service"),
        timer: include_str!("../units/spudguard-notification-backlog-refresh.timer"),
        program: "spudd",
        verb: "notification-backlog-refresh",
        options: &["--state", "--output"],
        setting: "notification_backlog_input",
        report: "notification-backlog.json",
        reads: "/var/lib/spudguard-shadow",
    },
    Refresh {
        name: "spudguard-backup-posture-refresh",
        service: include_str!("../units/spudguard-backup-posture-refresh.service"),
        timer: include_str!("../units/spudguard-backup-posture-refresh.timer"),
        program: "spudctl",
        verb: "backup-posture-refresh",
        options: &["--evidence-dir", "--max-backup-age-secs", "--max-verify-age-secs", "--max-restore-age-secs", "--output"],
        setting: "backup_posture_input",
        report: "backup-posture.json",
        reads: "/var/lib/spudguard-shadow-backup-evidence",
    },
    Refresh {
        name: "spudguard-custody-audit-refresh",
        service: include_str!("../units/spudguard-custody-audit-refresh.service"),
        timer: include_str!("../units/spudguard-custody-audit-refresh.timer"),
        program: "spudctl",
        verb: "case-custody-audit",
        options: &["--db", "--closing-db", "--baseline", "--output-snapshot"],
        setting: "case_custody_audit_input",
        report: "custody-audit.json",
        reads: "/var/lib/spudguard-shadow-backup",
    },
];

/// The settings of a unit file, as (section, name, value). Panics on what systemd would not take.
fn settings(text: &str) -> Vec<(String, String, String)> {
    let joined = text.replace("\\\n", " ");
    let (mut section, mut out) = (String::new(), Vec::new());
    for line in joined.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            assert!(["Unit", "Service", "Timer", "Install"].contains(&name), "section {name}");
            section = name.to_owned();
            continue;
        }
        let (name, value) = line.split_once('=').unwrap_or_else(|| panic!("not a setting: {line}"));
        assert!(!section.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric()), "{line}");
        out.push((section.clone(), name.to_owned(), value.to_owned()));
    }
    out
}

fn values<'a>(unit: &'a [(String, String, String)], section: &str, name: &str) -> Vec<&'a str> {
    unit.iter().filter(|(s, n, _)| s == section && n == name).map(|(_, _, v)| v.as_str()).collect()
}

/// No network, no capability, nothing writable but what is named.
fn assert_hardened(name: &str, unit: &[(String, String, String)]) {
    for (key, value) in [
        ("Type", "oneshot"),
        ("User", "spudguard-shadow"),
        ("Group", "spudguard-shadow"),
        ("UMask", "0077"),
        ("NoNewPrivileges", "yes"),
        ("CapabilityBoundingSet", ""),
        ("AmbientCapabilities", ""),
        ("ProtectSystem", "strict"),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateDevices", "yes"),
        ("PrivateNetwork", "yes"),
        ("IPAddressDeny", "any"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("RestrictNamespaces", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("LockPersonality", "yes"),
        ("MemoryDenyWriteExecute", "yes"),
        ("ProtectKernelTunables", "yes"),
        ("ProtectKernelModules", "yes"),
        ("ProtectControlGroups", "yes"),
        ("SystemCallArchitectures", "native"),
    ] {
        assert_eq!(values(unit, "Service", key), [value], "{name}: {key}");
    }
    assert_eq!(values(unit, "Service", "SystemCallFilter"), ["@system-service", "~@privileged @resources"], "{name}");
    for limit in ["TimeoutStartSec", "MemoryMax", "CPUQuota", "TasksMax"] {
        assert_eq!(values(unit, "Service", limit).len(), 1, "{name}: {limit}");
    }
    // Started by a timer or a failure only.
    assert!(!unit.iter().any(|(s, _, _)| s == "Install"), "{name}");
}

#[test]
fn every_refresh_is_hardened_and_hands_a_failure_on() {
    for r in &REFRESHES {
        let unit = settings(r.service);
        assert_hardened(r.name, &unit);
        assert_eq!(values(&unit, "Service", "ReadOnlyPaths"), [r.reads], "{}", r.name);
        assert_eq!(values(&unit, "Service", "ReadWritePaths"), [REPORTS], "{}", r.name);
        assert_eq!(values(&unit, "Service", "StateDirectory"), [REPORTS.strip_prefix("/var/lib/").unwrap()], "{}", r.name);
        assert_eq!(values(&unit, "Service", "StateDirectoryMode"), ["0700"], "{}", r.name);
        assert_eq!(values(&unit, "Unit", "ConditionPathExists").len(), 1, "{}", r.name);
        // The template is the shipped one; %n is the unit that failed. A bad answer is a failure too.
        assert_eq!(values(&unit, "Unit", "OnFailure"), ["spudguard-report-refresh-failed@%n.service"], "{}", r.name);
        assert!(values(&unit, "Service", "SuccessExitStatus").is_empty(), "{}", r.name);
        // The console shows the file the unit makes.
        let line = format!("# {} = \"{REPORTS}/{}\"\n", r.setting, r.report);
        assert!(include_str!("../../../console.example.toml").contains(&line), "{line}");
        let made = format!("{REPORTS}/{}", r.report);
        let mut commands = unit.iter().filter(|(_, n, _)| n.starts_with("Exec"));
        assert!(commands.any(|(_, _, v)| v.split(|c: char| c.is_whitespace() || "';".contains(c)).any(|w| w == made)), "{}", r.name);
    }
    let failed = settings(FAILED);
    assert_hardened("spudguard-report-refresh-failed@", &failed);
    assert!(values(&failed, "Service", "ExecStart")[0].contains("%i"));
    // A failure hook that fails starts no other.
    assert!(values(&failed, "Unit", "OnFailure").is_empty());
}

#[test]
fn every_refresh_has_its_timer() {
    for r in &REFRESHES {
        let unit = settings(r.timer);
        assert_eq!(values(&unit, "Timer", "Unit"), [format!("{}.service", r.name)]);
        assert_eq!(values(&unit, "Timer", "OnCalendar").len(), 1, "{}", r.name);
        assert_eq!(values(&unit, "Timer", "Persistent"), ["true"], "{}", r.name);
        assert_eq!(values(&unit, "Timer", "RandomizedDelaySec").len(), 1, "{}", r.name);
        assert_eq!(values(&unit, "Install", "WantedBy"), ["timers.target"], "{}", r.name);
    }
}

/// What the programs say of their own options: `spudd`'s help, and the usage text in the source
/// of `spudctl`, which this crate cannot build.
#[test]
fn every_refresh_names_a_program_and_options_that_exist() {
    let spudctl = include_str!("../../spudctl/src/operator_check.rs");
    for r in &REFRESHES {
        let unit = settings(r.service);
        let start = values(&unit, "Service", "ExecStart");
        let [start] = start[..] else { panic!("{}: one ExecStart", r.name) };
        assert!(start.contains(&format!("/usr/local/libexec/spudguard/{} {} ", r.program, r.verb)), "{start}");
        let given: Vec<&str> = start.split(|c: char| !(c == '-' || c.is_ascii_alphanumeric())).filter(|w| w.starts_with("--") && w.len() > 2).collect();
        let mut expected: Vec<&str> = r.options.to_vec();
        let mut sorted = given.clone();
        sorted.sort_unstable();
        expected.sort_unstable();
        assert_eq!(sorted, expected, "{}", r.name);
        let usage = if r.program == "spudd" {
            let help = Command::new(env!("CARGO_BIN_EXE_spudd")).args([r.verb, "--help"]).output().unwrap();
            assert!(help.status.success(), "{}", r.verb);
            String::from_utf8(help.stdout).unwrap()
        } else {
            assert!(spudctl.contains(&format!("\n    \"{}\",\n", r.verb)), "{} is one of spudctl's verbs", r.verb);
            let text = spudctl.lines().find_map(|l| l.strip_prefix("pub const USAGE: &str = \"")).unwrap();
            let verb = format!("{} ", r.verb);
            text.split("\\n").find(|l| l.starts_with(&verb)).unwrap().to_owned()
        };
        for option in given {
            assert!(usage.split(|c: char| c.is_whitespace() || "[]<>|,".contains(c)).any(|w| w == option), "{} {option}", r.verb);
        }
    }
}

/// The `sh` script of a unit's command, as systemd hands it over: `$$` is a `$`. A single one, or a
/// `%`, systemd would put something else for; so would it for a backslash.
fn sh_script(command: &str) -> String {
    let script = command.strip_prefix("/bin/sh -euc '").and_then(|s| s.strip_suffix('\'')).unwrap();
    assert!(!script.replace("$$", "").contains(['$', '%', '\\', '\'']), "{script}");
    script.replace("$$", "$")
}

/// The systems these run on need not have `/bin` and `/usr/bin` as one folder.
#[test]
fn every_command_is_by_a_path_every_system_has() {
    let services = REFRESHES.iter().map(|r| r.service).chain([FAILED]);
    for (_, name, value) in services.flat_map(settings).filter(|(_, n, _)| n.starts_with("Exec")) {
        assert!(value.starts_with("/bin/") || value.starts_with("/usr/local/libexec/spudguard/"), "{name}={value}");
        assert!(!value.contains("/usr/bin/"), "{name}={value}");
    }
    assert!(values(&settings(FAILED), "Service", "ExecStart")[0].starts_with("/bin/echo "));
}

const OLD_REPORT: &str = "the report from before";

/// The custody unit's two scripts, in a made-up `/var/lib`, with a stand-in for `spudctl`.
struct Custody {
    _dir: tempfile::TempDir,
    live: PathBuf,
    snapshots: PathBuf,
    reports: PathBuf,
    stand_in: PathBuf,
    start: String,
    publish: String,
}

impl Custody {
    /// With these snapshots, and a report from before.
    fn new(snapshots: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let lib = dir.path();
        let (reports, live) = (lib.join("spudguard-shadow-reports"), lib.join("spudguard-shadow-backup/live"));
        let (folder, stand_in) = (live.join("snapshots"), lib.join("spudctl"));
        for d in [&reports, &folder.join(".staging-x")] {
            std::fs::create_dir_all(d).unwrap();
        }
        for name in snapshots {
            std::fs::create_dir(folder.join(name)).unwrap();
        }
        std::fs::write(reports.join("custody-audit.json"), OLD_REPORT).unwrap();
        let unit = settings(REFRESHES[2].service);
        let script = |name: &str| {
            let commands = values(&unit, "Service", name);
            let [command] = commands[..] else { panic!("one {name}") };
            sh_script(command)
                .replace("/usr/local/libexec/spudguard/spudctl", &format!("/bin/sh {}", stand_in.display()))
                .replace("/var/lib/", &format!("{}/", lib.display()))
        };
        let (start, publish) = (script("ExecStart"), script("ExecStopPost"));
        Custody { _dir: dir, live, snapshots: folder, reports, stand_in, start, publish }
    }

    /// `ExecStart`, with a `spudctl` that answers `code`. Like the real one it never replaces a
    /// file; if it `writes`, it says what it was asked. Its own answer, and what it complained of.
    fn start(&self, code: u8, writes: bool) -> (i32, String) {
        let body = if writes { "for out; do :; done; [ ! -e \"$out\" ] || exit 2; echo \"$@\" >\"$out\"" } else { ":" };
        std::fs::write(&self.stand_in, format!("{body}\nexit {code}\n")).unwrap();
        // An argument that is not the unit's must not reach `spudctl`.
        let out = Command::new("/bin/sh").args(["-euc", &self.start, "sh", "--stray"]).output().unwrap();
        (out.status.code().unwrap(), String::from_utf8(out.stderr).unwrap())
    }

    /// `ExecStopPost`, after an `ExecStart` that ended in `status`: whether it succeeded, and what
    /// it complained of.
    fn publish(&self, status: Option<&str>) -> (bool, String) {
        let mut sh = Command::new("/bin/sh");
        sh.args(["-euc", &self.publish]).env_remove("EXIT_STATUS");
        if let Some(status) = status {
            sh.env("EXIT_STATUS", status);
        }
        let out = sh.output().unwrap();
        (out.status.success(), String::from_utf8(out.stderr).unwrap())
    }

    /// A whole run: the answer of `ExecStart`, and whether `ExecStopPost` succeeded.
    fn run(&self, code: u8, writes: bool) -> (i32, bool) {
        let (answer, _) = self.start(code, writes);
        (answer, self.publish(Some(&answer.to_string())).0)
    }

    fn order(&self, text: &str) {
        std::fs::write(self.live.join("publish-order"), text).unwrap();
    }

    fn next(&self) -> PathBuf {
        self.reports.join("custody-audit.next")
    }

    fn report(&self) -> String {
        std::fs::read_to_string(self.reports.join("custody-audit.json")).unwrap()
    }

    /// What `spudctl` is asked when `snapshot` is the newest.
    fn asked(&self, snapshot: &str, more: &str) -> String {
        let db = self.snapshots.join(snapshot).join("shadow-queue.sqlite");
        format!("case-custody-audit --db {}{more} --output-snapshot {}\n", db.display(), self.next().display())
    }

    /// A run audits `snapshot`, and shows that.
    fn assert_audits(&self, snapshot: &str, why: &str) {
        assert_eq!(self.run(0, true), (0, true), "{why}");
        assert_eq!(self.report(), self.asked(snapshot, ""), "{why}");
    }

    /// A run is refused before `spudctl`, says why, and leaves the report as it was.
    fn assert_refuses(&self, reason: &str, why: &str) {
        let before = self.report();
        assert_eq!(self.start(0, true), (2, format!("custody audit not refreshed: {reason}\n")), "{why}");
        assert!(!self.next().exists(), "{why}");
        assert_eq!(self.publish(Some("2")), (true, String::new()), "{why}");
        assert_eq!(self.report(), before, "{why}");
    }
}

#[test]
fn the_custody_refresh_audits_the_newest_snapshot_and_publishes_whatever_it_found() {
    let c = Custody::new(&["snap-001-b", "snap-002-a"]);
    let newest = c.snapshots.join("snap-002-a");
    // Found something: shown all the same, and the unit still fails.
    assert_eq!(c.run(3, true), (3, true));
    assert_eq!(c.report(), c.asked("snap-002-a", ""));
    // With the closing ledger and an earlier report, over the report from before.
    std::fs::write(newest.join("case-closings.sqlite"), b"").unwrap();
    std::fs::write(c.reports.join("custody-baseline.json"), b"").unwrap();
    assert_eq!(c.run(0, true), (0, true));
    let shown = |p: &Path| p.display().to_string();
    let more = format!(" --closing-db {}/case-closings.sqlite --baseline {}/custody-baseline.json", shown(&newest), shown(&c.reports));
    assert_eq!(c.report(), c.asked("snap-002-a", &more));
    // Refused: the report from before stays.
    assert_eq!(c.run(2, false), (2, true));
    assert_eq!(c.report(), c.asked("snap-002-a", &more));
    // Cut short before its rename: that report is shown, and does not stop the next run.
    std::fs::write(c.next(), b"cut short").unwrap();
    assert_eq!(c.run(2, false), (2, true));
    assert_eq!(c.report(), "cut short");
    std::fs::write(c.next(), b"cut short").unwrap();
    assert_eq!(c.run(0, true), (0, true));
    assert_eq!(c.report(), c.asked("snap-002-a", &more));
    // It never opens the running manager's own stores.
    assert!(!c.start.contains("spudguard-shadow/"));
}

/// The names carry the wall clock's time, so after it steps back the newest name sorts first.
#[test]
fn the_custody_refresh_goes_by_the_order_the_snapshots_were_published_in() {
    let c = Custody::new(&["snap-20261201-a", "snap-20261202_b", "snap-20991231-c"]);
    c.assert_audits("snap-20991231-c", "no publish-order: the last name");
    for (text, why) in [
        ("snap-20261201-a\nsnap-20991231-c\nsnap-20261202_b\n", "the clock stepped back"),
        ("snap-20991231-c\nsnap-20261202_b", "no newline at the end"),
        ("\nsnap-20991231-c\n\nsnap-20261202_b\n\n\n", "empty lines"),
    ] {
        c.order(text);
        c.assert_audits("snap-20261202_b", why);
    }
    c.order("snap-20991231-c\nsnap-20261202_b\nsnap-20261201-a\n");
    c.assert_audits("snap-20261201-a", "stepped back again");
    std::fs::remove_file(c.live.join("publish-order")).unwrap();
    c.assert_audits("snap-20991231-c", "no publish-order again");
}

/// Never the last name instead: that may be the wrong snapshot, and nobody would be told.
#[test]
fn the_custody_refresh_refuses_an_order_it_cannot_trust() {
    // Every folder a bad name would lead to is there, so only the name is wrong.
    let c = Custody::new(&["snap-", "snap-a b", "snap-a.b", "snap-a;b", " snap-c", "snap-c ", "snap-c\r", "other", "snap-dir", "snap-zz"]);
    std::fs::create_dir(c.live.join("outside")).unwrap();
    for name in [
        "snap-dir/../../outside", "snap-dir/../snap-zz", "snap-dir/", "../outside", "..", "/", "snap-", "snap-a b", "snap-a.b", "snap-a;b", " snap-c",
        "snap-c ", "snap-c\r", "other", "xsnap-dir", "-snap-dir",
    ] {
        for order in [format!("{name}\n"), name.to_owned(), format!("snap-zz\n{name}\n\n"), format!("{name}\nsnap-zz\n")] {
            c.order(&order);
            c.assert_refuses("publish-order holds a bad name", &order);
        }
    }
    for order in ["", "\n\n"] {
        c.order(order);
        c.assert_refuses("publish-order is empty", order);
    }
    c.order("snap-zz\nsnap-gone\n");
    c.assert_refuses("the newest snapshot is not there", "a snapshot that was removed");

    // Not a file of its own, even if it says the right thing.
    let order = c.live.join("publish-order");
    std::fs::rename(&order, c.live.join("elsewhere")).unwrap();
    for target in ["elsewhere", "nowhere"] {
        std::fs::write(c.live.join("elsewhere"), "snap-zz\n").unwrap();
        symlink(target, &order).unwrap();
        c.assert_refuses("publish-order is not a plain file", target);
        std::fs::remove_file(&order).unwrap();
    }
    std::fs::create_dir(&order).unwrap();
    c.assert_refuses("publish-order is not a plain file", "a folder");
}

#[test]
fn the_custody_refresh_refuses_a_snapshot_that_is_not_a_folder() {
    const GONE: &str = "the newest snapshot is not there";
    let c = Custody::new(&[]);
    c.assert_refuses(GONE, "no snapshot");
    std::fs::create_dir(c.live.join("outside")).unwrap();
    let last = c.snapshots.join("snap-zz");
    for order in [None, Some("snap-zz\n")] {
        if let Some(order) = order {
            c.order(order);
        }
        symlink(c.live.join("outside"), &last).unwrap();
        c.assert_refuses(GONE, "a link to a folder");
        std::fs::remove_file(&last).unwrap();
        std::fs::write(&last, b"").unwrap();
        c.assert_refuses(GONE, "a file");
        std::fs::remove_file(&last).unwrap();
    }
    std::fs::create_dir(&last).unwrap();
    c.assert_audits("snap-zz", "a folder");
}

/// A report is shown after a 0 or a 3, and only then; and if it cannot be, the unit fails.
#[test]
fn the_custody_refresh_publishes_by_what_the_audit_answered() {
    let c = Custody::new(&["snap-1"]);
    for status in ["0", "3"] {
        std::fs::write(c.next(), status).unwrap();
        assert_eq!(c.publish(Some(status)), (true, String::new()), "{status}");
        assert_eq!(c.report(), status);
        // An audit that answered and left no report: said, and the unit fails.
        assert!(!c.next().exists());
        let (ok, said) = c.publish(Some(status));
        assert!(!ok && said.contains("custody-audit.next"), "{status}: {said}");
        assert_eq!(c.report(), status);
    }
    // Refused, killed, or never started.
    for status in [Some("2"), Some("1"), Some("30"), Some("TERM"), Some(""), None] {
        assert_eq!(c.publish(status), (true, String::new()), "{status:?}");
        std::fs::write(c.next(), "unfinished").unwrap();
        assert_eq!(c.publish(status), (true, String::new()), "{status:?}");
        assert!(c.next().exists(), "{status:?}");
        std::fs::remove_file(c.next()).unwrap();
        assert_eq!(c.report(), "3", "{status:?}");
    }
}

#[test]
fn the_custody_refresh_refuses_a_link_where_its_report_goes() {
    let c = Custody::new(&["snap-1"]);
    for target in ["nowhere", "custody-baseline.json"] {
        std::fs::write(c.reports.join("custody-baseline.json"), b"an earlier one").unwrap();
        symlink(target, c.next()).unwrap();
        let said = "custody audit not refreshed: custody-audit.next is a symbolic link\n";
        assert_eq!(c.start(0, true), (2, said.to_owned()), "{target}");
        assert_eq!(c.publish(Some("2")), (true, String::new()), "{target}");
        assert_eq!(c.report(), OLD_REPORT, "{target}");
        assert!(std::fs::symlink_metadata(c.next()).unwrap().is_symlink(), "{target}");
        assert!(!c.reports.join("nowhere").exists(), "{target}");
        std::fs::remove_file(c.next()).unwrap();
    }
}
