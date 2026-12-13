//! Validation of the opt-in correlation of machine-speed attack behaviour (`agentic`).
//!
//! Safe by construction: every event is a synthetic record built in memory and passed through
//! the real engine and the correlator. Nothing is sent, run or contacted. Addresses are the
//! documentation ranges (RFC 5737, RFC 3849) or made from numbers.
use proptest::prelude::*;
use spud_detect::agentic::*;
use spud_detect::{EngineSnapshot, Level, RuleEngine, RuleEvent, RuleMatch, STATE_SCHEMA, baseline_rules};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

const T: u64 = 1_800_000_000;
const ATTACKER: &str = "198.51.100.66";
const OWNER: &str = "192.0.2.20";

type Fields = Vec<(String, String)>;

fn fields(pairs: &[(&str, &str)]) -> Fields {
    pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
}
/// A TCP connection the firewall of a machine refused.
fn block(src: &str, dst: &str, port: u16) -> Fields {
    block_flags(src, dst, port, "SYN")
}
fn block_flags(src: &str, dst: &str, port: u16, flags: &str) -> Fields {
    let message =
        format!("[UFW BLOCK] IN=eth0 OUT= SRC={src} DST={dst} PROTO=TCP SPT=40000 DPT={port} RES=0x00 {flags} URGP=0");
    let port = port.to_string();
    fields(&[("decoder", "firewall"), ("srcip", src), ("dstip", dst), ("dstport", &port), ("message", &message)])
}
fn web(src: &str, url: &str, status: &str) -> Fields {
    let message = format!("{src} - - \"GET {url} HTTP/1.1\" {status} 0");
    fields(&[("decoder", "web-log"), ("srcip", src), ("url", url), ("status", status), ("message", &message)])
}
fn ssh_fail(src: &str, user: &str) -> Fields {
    let message = format!("Failed password for {user} from {src} port 40000 ssh2");
    fields(&[("decoder", "sshd"), ("srcip", src), ("srcuser", user), ("message", &message)])
}
fn ssh_invalid(src: &str, user: &str) -> Fields {
    let message = format!("Invalid user {user} from {src} port 40000");
    fields(&[("decoder", "sshd"), ("srcip", src), ("srcuser", user), ("message", &message)])
}
fn ssh_ok(src: &str, user: &str) -> Fields {
    let message = format!("Accepted publickey for {user} from {src} port 40000 ssh2");
    fields(&[("decoder", "sshd"), ("srcip", src), ("dstuser", user), ("message", &message)])
}
fn sudo_denied() -> Fields {
    fields(&[("decoder", "sudo"), ("message", "svc : user NOT in sudoers ; TTY=unknown ; COMMAND=/bin/sh")])
}
fn sudo_ok() -> Fields {
    fields(&[("decoder", "sudo"), ("message", "op : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true")])
}
/// A shell run by the web server's account.
fn web_shell() -> Fields {
    process("33")
}
fn process(euid: &str) -> Fields {
    fields(&[
        ("decoder", "auditd"),
        ("audit.key", "defense_exec"),
        ("audit.type", "SYSCALL"),
        ("audit.success", "yes"),
        ("audit.exe", "/usr/bin/dash"),
        ("audit.euid", euid),
        ("audit.auid", "4294967295"),
        ("audit.tty", "(none)"),
    ])
}

fn event<'a>(asset: &'a str, record: &'a Fields) -> RuleEvent<'a> {
    RuleEvent { asset, fields: record.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect() }
}

/// The real engine with its full corpus, and the correlator beside it.
struct Lab {
    engine: RuleEngine,
    agentic: AgenticCorrelator,
    found: Vec<AgenticFinding>,
    matched: Vec<u32>,
}
impl Lab {
    fn new() -> Self {
        Self {
            engine: RuleEngine::new(baseline_rules().unwrap()).unwrap(),
            agentic: AgenticCorrelator::new(),
            found: Vec::new(),
            matched: Vec::new(),
        }
    }
    fn feed(&mut self, asset: &str, record: &Fields, at: u64) -> &mut Self {
        let judged = event(asset, record);
        let matched = self.engine.evaluate(&judged, T + at).unwrap();
        self.matched.extend(matched.map(|m| m.id));
        self.found.extend(self.agentic.observe(&judged, matched, T + at, T + at).unwrap());
        self
    }
    /// The codes found, in order.
    fn codes(&self) -> Vec<&'static str> {
        self.found.iter().map(|f| f.code).collect()
    }
    fn quiet(&self, what: &str) {
        assert!(self.found.is_empty(), "{what}: {:?}", self.found);
    }
}
const RECON: &str = "sg-agentic-recon-burst-v1";
const CONTROL: &str = "sg-agentic-control-plane-probe-v1";
const CHAIN: &str = "sg-agentic-credential-chain-v1";

/// Refused ports, guessed accounts and web probes on one machine, one signal a second.
fn mixed_burst() -> Vec<Fields> {
    vec![
        block(ATTACKER, "203.0.113.10", 5432),
        ssh_invalid(ATTACKER, "deploy"),
        web(ATTACKER, "/.env", "404"),
        block(ATTACKER, "203.0.113.10", 6379),
        ssh_invalid(ATTACKER, "svc-ci"),
        web(ATTACKER, "/.git/config", "403"),
        block(ATTACKER, "203.0.113.10", 27017),
        ssh_invalid(ATTACKER, "backup"),
        web(ATTACKER, "/cgi-bin/test", "404"),
    ]
}

// --- The rules themselves -----------------------------------------------------------------

#[test]
fn codes_labels_and_levels_are_fixed() {
    assert_eq!(AGENTIC_RULES.map(AgenticRule::code), [RECON, CONTROL, CHAIN]);
    assert_eq!(AGENTIC_RULES.map(AgenticRule::floor), [Level::Medium, Level::Medium, Level::High]);
    for rule in AGENTIC_RULES {
        let label = rule.label();
        assert!(!label.description.is_empty() && label.description.len() <= 90, "{rule:?}");
        assert!((1..=3).contains(&label.groups.len()), "{rule:?}");
    }
    assert!(ATTACK_RELEASE.contains("v17.1"));
}

// --- Scenario 1: reconnaissance burst -----------------------------------------------------

#[test]
fn recon_burst_over_ports_web_and_logins_on_one_machine() {
    let mut lab = Lab::new();
    for (i, record) in mixed_burst().iter().enumerate() {
        lab.feed("web-1", record, i as u64);
        assert_eq!(lab.found.len(), usize::from(i >= 7), "fires at the eighth distinct surface ({i})");
    }
    assert_eq!(lab.codes(), [RECON], "once, not again within the cooldown");
    let f = &lab.found[0];
    assert_eq!((f.level, f.source), (Level::Medium, Some(ATTACKER.parse().unwrap())));
    assert_eq!((f.evidence, f.targets, f.asset.as_str(), f.stage), (RECON_SURFACES, 1, "web-1", None));
    assert_eq!((f.first_seconds, f.last_seconds), (T, T + 7));
    assert_eq!(f.techniques, ["T1046", "T1595"]);
}

#[test]
fn recon_burst_over_many_machines() {
    let mut lab = Lab::new();
    for (i, (host, port)) in
        (1..=3).flat_map(|h| [5432, 6379, 27017].map(|p| (h, p))).enumerate().collect::<Vec<_>>()
    {
        lab.feed(&format!("host-{host}"), &block(ATTACKER, &format!("203.0.113.{host}"), port), i as u64 / 4);
    }
    assert_eq!(lab.codes(), [RECON]);
    assert_eq!((lab.found[0].targets, lab.found[0].techniques.as_slice()), (3, ["T1046"].as_slice()));
}

/// A path that servers read differently is told from another one by every reading, not only by
/// the first: here one server would see `/health` both times, and others two applications.
#[test]
fn ambiguous_web_probes_are_one_surface_each() {
    // Six surfaces, then the web probes: eight are needed.
    let probed = |urls: &[String]| {
        let mut lab = Lab::new();
        for port in [5432, 6379, 27017] {
            lab.feed("web-1", &block(ATTACKER, "203.0.113.10", port), 0);
        }
        for user in ["deploy", "svc-ci", "backup"] {
            lab.feed("web-1", &ssh_invalid(ATTACKER, user), 0);
        }
        for (i, url) in urls.iter().enumerate() {
            let record = web(ATTACKER, url, "200");
            let matched = Some(RuleMatch { id: 31103, level: 7, log: true });
            let at = T + 1 + i as u64;
            lab.found.extend(lab.agentic.observe(&event("web-1", &record), matched, at, at).unwrap());
        }
        lab.codes()
    };
    for way in ["..;/", "..;x/", "..\\", "..%2f", "..%5c", "..%3b/"] {
        let [one, two] = ["/app1", "/app2"].map(|app| format!("{app}/{way}health"));
        assert_eq!(probed(&[one.clone(), two.clone()]), [RECON], "{one} and {two}");
        assert!(probed(&[one.clone(), one.clone(), one.clone()]).is_empty(), "{one}, repeated");
    }
    // Spellings that every server reads as the same path are one surface.
    assert!(probed(&["/app1/x", "/%61pp1/./x;v=1", "/APP1//x"].map(str::to_owned)).is_empty());
}

#[test]
fn recon_window_and_count_boundaries() {
    // Eight surfaces across exactly the window, then one second more.
    for (span, expected) in [(BURST_SECONDS, 1), (BURST_SECONDS + 1, 0)] {
        let mut lab = Lab::new();
        for (i, record) in mixed_burst().iter().take(RECON_SURFACES).enumerate() {
            lab.feed("web-1", record, if i == 0 { 0 } else { span });
        }
        assert_eq!(lab.found.len(), expected, "span {span}");
    }
    // Seven distinct surfaces, however often repeated.
    let mut lab = Lab::new();
    for round in 0..4 {
        for record in mixed_burst().iter().take(RECON_SURFACES - 1) {
            lab.feed("web-1", record, round);
        }
    }
    lab.quiet("seven surfaces repeated");
}

#[test]
fn recon_is_named_again_after_the_cooldown_and_not_before() {
    let mut lab = Lab::new();
    for start in [0, COOLDOWN_SECONDS - 20, COOLDOWN_SECONDS + 20] {
        for (i, record) in mixed_burst().iter().enumerate() {
            lab.feed("web-1", record, start + i as u64);
        }
    }
    assert_eq!(lab.codes(), [RECON, RECON]);
    assert_eq!(lab.found[1].first_seconds, T + COOLDOWN_SECONDS + 20);
}

#[test]
fn an_internal_source_is_more_serious() {
    let private = Ipv4Addr::new(10, 0, 0, 5).to_string();
    let mapped = format!("::ffff:{private}");
    for source in [private.as_str(), "fd00::5", mapped.as_str()] {
        let mut lab = Lab::new();
        for (i, record) in mixed_burst().iter().enumerate() {
            let mut record = record.clone();
            record.iter_mut().filter(|(k, _)| k == "srcip").for_each(|(_, v)| *v = source.to_owned());
            lab.feed("web-1", &record, i as u64);
        }
        assert_eq!(lab.codes(), [RECON], "{source}");
        assert_eq!(lab.found[0].level, Level::High, "{source}");
        assert_eq!(lab.found[0].source.unwrap(), source.parse::<IpAddr>().unwrap().to_canonical());
    }
}

// --- Scenario 2: management consoles ------------------------------------------------------

#[test]
fn control_plane_probe_over_ports_and_paths() {
    let mut lab = Lab::new();
    lab.feed("node-1", &block(ATTACKER, "203.0.113.10", 2375), 0)
        .feed("node-1", &block(ATTACKER, "203.0.113.10", 6443), 1)
        .feed("node-1", &web(ATTACKER, "/actuator/env", "401"), 2)
        .feed("node-1", &web(ATTACKER, "/manager/html", "403"), 3);
    lab.quiet("four management surfaces");
    lab.feed("node-1", &block(ATTACKER, "203.0.113.10", 11434), 4);
    assert_eq!(lab.codes(), [CONTROL]);
    let f = &lab.found[0];
    assert_eq!((f.evidence, f.level), (CONTROL_SURFACES, Level::Medium));
    assert_eq!(f.techniques, ["T1046", "T1595"]);
}

/// The payload changes, the console asked for does not.
#[test]
fn rewritten_paths_are_the_same_console() {
    let spellings = ["/admin", "/ADMIN/", "//admin/./x", "/%61dmin?a=1", "/admin;x=1", "/Admin/%2e/y#z"];
    let mut lab = Lab::new();
    for (i, url) in spellings.iter().enumerate() {
        lab.feed("web-1", &web(ATTACKER, url, "403"), i as u64);
    }
    lab.quiet("one console spelled six ways is one surface");
    let consoles = ["/%61ctuator/env", "//manager/html", "/API2/json/nodes", "/phpMyAdmin/"];
    for (i, url) in consoles.iter().enumerate() {
        lab.feed("web-1", &web(ATTACKER, url, "403"), 6 + i as u64);
    }
    assert_eq!(lab.codes(), [CONTROL], "five consoles, each in disguise");
}

/// Every one of these reaches the console on some server or proxy in use, so none of them may
/// read as another path, and least of all as a health check.
#[test]
fn a_console_behind_dots_parameters_or_a_whole_address_is_still_a_console() {
    let padded = format!("/{}phpmyadmin/index.php", "./".repeat(300));
    let consoles = [
        "/static/../admin/",
        "/;v=1/manager/html",
        "HTTP://web-1.example.test:8080/actuator/env",
        padded.as_str(),
        "/health/..;/metrics/%2e%2e/../console",
    ];
    let mut lab = Lab::new();
    for (i, url) in consoles.iter().enumerate() {
        lab.feed("web-1", &web(ATTACKER, url, "403"), i as u64);
    }
    assert_eq!(lab.codes(), [CONTROL]);
    assert_eq!(lab.found[0].evidence, consoles.len());
    // A path cannot climb above its root, and a health check asked for by its whole address is one.
    let mut lab = Lab::new();
    for (i, url) in ["/../../admin", "/x/../../admin", "http://web-1.example.test/healthz", "/x/../ping"].iter().enumerate() {
        lab.feed("web-1", &web(ATTACKER, url, "403"), i as u64);
    }
    lab.quiet("one console and two health checks");
}

/// Servers and proxies differ over `;`, `%2f` and `\`. A path that only some of them take for a
/// health check, or for anything else harmless, is judged by what the others would serve.
#[test]
fn a_console_that_only_some_servers_would_find_is_still_a_console() {
    const OTHERS: [&str; 4] = ["/manager/html", "/actuator/env", "/console", "/phpmyadmin/"];
    let with_four_others = |url: &str| {
        let mut lab = Lab::new();
        for (i, url) in OTHERS.into_iter().chain([url]).enumerate() {
            lab.feed("web-1", &web(ATTACKER, url, "403"), i as u64);
        }
        lab.codes()
    };
    for url in [
        "/admin/..;x/health",
        "/admin/..%2fhealth",
        "/admin/..%5Chealth",
        "/admin/..\\health",
        "/admin/..%3b/health",
        "/health/..;/admin",
        "/health/..%3b/admin",
        "/health/..%2Fadmin",
        "/health;%2f..%2fadmin",
        "/static\\..\\admin",
        "/static/..%5cadmin",
        "/x%2f..%2fadmin;%2f..",
        "http://web-1.example.test\\admin",
    ] {
        assert_eq!(with_four_others(url), [CONTROL], "{url}");
    }
    for url in ["/x/../ping", "http://web-1.example.test/healthz", "/health;v=1", "/healthz/a%20b", "/static/app.js"] {
        assert!(with_four_others(url).is_empty(), "{url}");
    }
    // An attack pattern in a request counts unless it is, to every server, a health check.
    let traced = |url: &str| {
        let mut a = AgenticCorrelator::new();
        let matched = Some(RuleMatch { id: 31103, level: 5, log: true });
        a.observe(&event("web-1", &web(ATTACKER, url, "200")), matched, T, T).unwrap();
        a.source_len()
    };
    for url in ["/app/..;/health", "/app/..%2fhealth", "/app/..\\health"] {
        assert_eq!(traced(url), 1, "{url}");
    }
    for url in ["/x/../ping", "http://web-1.example.test/healthz", "/health;v=1", "/healthz/a%20b"] {
        assert_eq!(traced(url), 0, "{url}");
    }
}

#[test]
fn a_cluster_probe_needs_several_kinds_of_console() {
    let probe = |ports: &[u16]| {
        let mut lab = Lab::new();
        for host in 1..=4 {
            for port in ports {
                lab.feed(&format!("node-{host}"), &block(ATTACKER, &format!("203.0.113.{host}"), *port), host);
            }
        }
        lab.codes()
    };
    assert!(probe(&[8006, 10250]).is_empty(), "two kinds");
    assert!(probe(&[8006, 10250, 2379]).contains(&CONTROL));
}

// --- Scenario 3: credential chain ---------------------------------------------------------

fn guesses(lab: &mut Lab, asset: &str, from: u64) {
    for i in 0..CHAIN_FAILURES as u64 {
        lab.feed(asset, &ssh_fail(ATTACKER, "svc"), from + i);
    }
}

#[test]
fn failed_logins_then_other_machines() {
    let mut lab = Lab::new();
    guesses(&mut lab, "web-1", 0);
    lab.feed("db-1", &ssh_ok(ATTACKER, "svc"), 20);
    lab.quiet("one other machine");
    lab.feed("db-2", &block(ATTACKER, "203.0.113.12", 5432), 25);
    assert_eq!(lab.codes(), [CHAIN]);
    let f = &lab.found[0];
    assert_eq!((f.stage, f.level, f.targets), (Some(ChainStage::Movement), Level::High, 2));
    assert_eq!((f.first_seconds, f.last_seconds, f.evidence), (T, T + 25, CHAIN_FAILURES));
    assert_eq!(f.techniques, ["T1110", "T1021"]);
    // The other machines first, then the failures: not a chain.
    let mut lab = Lab::new();
    lab.feed("web-1", &ssh_fail(ATTACKER, "svc"), 0)
        .feed("db-1", &ssh_ok(ATTACKER, "svc"), 1)
        .feed("db-2", &ssh_ok(ATTACKER, "svc"), 2);
    guesses(&mut lab, "web-1", 3);
    lab.quiet("failures after the logins");
}

/// A gateway's firewall reports for every machine behind it: there the machines are the
/// addresses, and only internal ones count.
#[test]
fn movement_seen_only_by_a_gateway() {
    let run = |dst: fn(u16) -> String| {
        let mut lab = Lab::new();
        guesses(&mut lab, "web-1", 0);
        for i in 1..=3 {
            lab.feed("gateway", &block(ATTACKER, &dst(i), 5432), 20);
        }
        lab.codes()
    };
    assert_eq!(run(|i| format!("fd00::{i}")), [CHAIN]);
    assert!(run(|i| format!("203.0.113.{i}")).is_empty(), "outside addresses are not the owner's machines");
}

#[test]
fn guessed_login_then_refused_privilege_or_process() {
    for step in [sudo_denied(), web_shell(), process("1000")] {
        let mut lab = Lab::new();
        guesses(&mut lab, "web-1", 0);
        lab.feed("web-1", &ssh_ok(ATTACKER, "svc"), 12);
        lab.quiet("the login alone is the typed rules' business");
        lab.feed("web-1", &step, 15);
        assert_eq!(lab.codes(), [CHAIN], "{step:?}");
        let f = &lab.found[0];
        assert_eq!((f.stage, f.source), (Some(ChainStage::LoginThenEscalation), Some(ATTACKER.parse().unwrap())));
        assert_eq!((f.first_seconds, f.last_seconds), (T + 12, T + 15));
    }
    // Another machine, another source, or too late: no chain.
    for (asset, src, at) in [("web-2", ATTACKER, 15), ("web-1", OWNER, 15), ("web-1", ATTACKER, 12 + CHAIN_SECONDS + 1)]
    {
        let mut lab = Lab::new();
        guesses(&mut lab, "web-1", 0);
        lab.feed("web-1", &ssh_ok(src, "svc"), 12).feed(asset, &web_shell(), at);
        lab.quiet("unrelated login and process");
    }
}

#[test]
fn refused_privilege_then_process() {
    let mut lab = Lab::new();
    for i in 0..CHAIN_DENIALS as u64 {
        lab.feed("web-1", &sudo_denied(), i);
    }
    lab.quiet("refusals alone");
    lab.feed("web-1", &web_shell(), 5);
    assert_eq!(lab.codes(), [CHAIN]);
    let f = &lab.found[0];
    assert_eq!((f.stage, f.source), (Some(ChainStage::DeniedThenProcess), None));
    assert_eq!(f.techniques, ["T1548"]);
    // The order matters: the process first is not a chain.
    let mut lab = Lab::new();
    lab.feed("web-1", &web_shell(), 0);
    for i in 0..CHAIN_DENIALS as u64 {
        lab.feed("web-1", &sudo_denied(), 1 + i);
    }
    lab.quiet("a process before the refusals");
}

/// The kernel's own record of a refusal counts too, but one refusal that leaves both a log
/// line and an audit record is one refusal.
#[test]
fn audit_refusals_count_and_are_not_added_to_log_lines() {
    let mut lab = Lab::new();
    for i in 0..CHAIN_DENIALS as u64 {
        assert!(lab.agentic.observe_privilege_denied("web-1", T + i, T + i).unwrap().is_empty());
    }
    lab.feed("web-1", &web_shell(), 5);
    assert_eq!(lab.codes(), [CHAIN]);

    let mut lab = Lab::new();
    for i in 0..CHAIN_DENIALS as u64 - 1 {
        lab.feed("web-1", &sudo_denied(), i);
        assert!(lab.agentic.observe_privilege_denied("web-1", T + i, T + i).unwrap().is_empty());
    }
    lab.feed("web-1", &web_shell(), 5);
    lab.quiet("two refusals recorded twice");
}

/// A finding that is over must not hide a later one, and must not come back by itself.
#[test]
fn old_evidence_neither_returns_nor_hides_new_evidence() {
    let mut lab = Lab::new();
    guesses(&mut lab, "web-1", 0);
    lab.feed("db-1", &ssh_ok(ATTACKER, "svc"), 20).feed("db-2", &ssh_ok(ATTACKER, "svc"), 21);
    assert_eq!(lab.codes(), [CHAIN]);
    lab.feed("web-1", &ssh_fail(ATTACKER, "svc"), 900);
    assert_eq!(lab.found.len(), 1, "one later failure brings nothing back");
    guesses(&mut lab, "web-1", 901);
    lab.feed("db-3", &ssh_ok(ATTACKER, "svc"), 920).feed("db-4", &ssh_ok(ATTACKER, "svc"), 921);
    assert_eq!(lab.codes(), [CHAIN, CHAIN]);
    assert_eq!(lab.found[1].last_seconds, T + 921);

    // On one machine: a chain that followed a login, then one that did not.
    let mut lab = Lab::new();
    guesses(&mut lab, "web-1", 0);
    lab.feed("web-1", &ssh_ok(ATTACKER, "svc"), 12).feed("web-1", &web_shell(), 13);
    for i in 0..CHAIN_DENIALS as u64 {
        lab.feed("web-1", &sudo_denied(), 900 + i);
    }
    lab.feed("web-1", &web_shell(), 910);
    assert_eq!(
        lab.found.iter().map(|f| f.stage).collect::<Vec<_>>(),
        [Some(ChainStage::LoginThenEscalation), Some(ChainStage::DeniedThenProcess)]
    );
}

/// All three scenarios as one intrusion, through the event-time engine the manager runs.
#[test]
fn a_whole_intrusion_through_the_event_time_engine() {
    let mut engine = RuleEngine::new(baseline_rules().unwrap()).unwrap().with_event_time(5).unwrap();
    let mut agentic = AgenticCorrelator::new();
    let mut story: Vec<(&str, Fields)> = mixed_burst().into_iter().map(|r| ("web-1", r)).collect();
    for port in [2375, 6443, 8006, 10250, 11434] {
        story.push(("web-1", block(ATTACKER, "203.0.113.10", port)));
    }
    story.extend((0..CHAIN_FAILURES).map(|_| ("web-1", ssh_fail(ATTACKER, "svc"))));
    story.push(("web-1", ssh_ok(ATTACKER, "svc")));
    story.push(("web-1", sudo_denied()));
    story.push(("db-1", ssh_ok(ATTACKER, "svc")));
    story.push(("db-2", ssh_ok(ATTACKER, "svc")));
    let mut found = Vec::new();
    let mut results = Vec::new();
    // Every pair of records arrives the wrong way round.
    for n in 0..story.len() as u64 {
        let i = if n ^ 1 < story.len() as u64 { n ^ 1 } else { n };
        let (asset, record) = &story[i as usize];
        let judged = event(asset, record);
        results.extend(engine.submit(i, &judged, T + i, T + n + 2).unwrap());
    }
    results.extend(engine.release_all().unwrap());
    assert_eq!(results.len(), story.len());
    for r in &results {
        let (asset, record) = &story[usize::try_from(r.token).unwrap()];
        let judged = event(asset, record);
        found.extend(agentic.observe(&judged, r.matched, r.event_seconds, T + 60).unwrap());
    }
    let mut codes: Vec<_> = found.iter().map(|f| f.code).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes, [CONTROL, CHAIN, RECON]);
    let stages: Vec<_> = found.iter().filter_map(|f| f.stage).collect();
    assert!(stages.contains(&ChainStage::Movement) && stages.contains(&ChainStage::LoginThenEscalation), "{stages:?}");
}

// --- Negative controls: ordinary activity stays quiet ---------------------------------------

#[test]
fn monitoring_and_health_checks_are_quiet() {
    let mut lab = Lab::new();
    for second in 0..600 {
        for host in 1..=10 {
            let asset = format!("host-{host}");
            // Scraping and polling, answered, refused, and during an outage.
            for path in ["/metrics", "/healthz", "/status", "/ping", "/server-status"] {
                let status = ["200", "401", "403", "404", "502"][(second % 5) as usize];
                lab.feed(&asset, &web(OWNER, path, status), second);
            }
            if second % 30 == 0 {
                for path in ["/admin", "/login", "/api2/json", "/manager/html", "/console", "/actuator/health"] {
                    lab.feed(&asset, &web(OWNER, path, if second < 300 { "200" } else { "503" }), second);
                }
            }
        }
    }
    lab.quiet("monitoring");
    assert_eq!(lab.agentic.source_len(), 0, "a health check leaves no trace at all");
}

#[test]
fn backups_cron_and_fleet_automation_are_quiet() {
    let mut lab = Lab::new();
    let cron = fields(&[
        ("decoder", "pam"),
        ("program_name", "CRON"),
        ("message", "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"),
    ]);
    for minute in 0..60 {
        for host in 1..=12 {
            let asset = format!("host-{host}");
            lab.feed(&asset, &cron, minute * 60)
                .feed(&asset, &ssh_ok(OWNER, "backup"), minute * 60)
                .feed(&asset, &sudo_ok(), minute * 60);
        }
    }
    lab.quiet("a job that logs in to every machine each minute");
    // The same job with a credential one group of machines no longer accepts.
    for host in 1..=5 {
        lab.feed(&format!("host-{host}"), &ssh_fail(OWNER, "backup"), 3600);
    }
    lab.quiet("a stale credential on five machines");
}

#[test]
fn a_person_who_mistypes_is_quiet() {
    let mut lab = Lab::new();
    // The wrong account name, then the wrong password, on one machine; then in, and at work.
    lab.feed("web-1", &ssh_invalid(OWNER, "opp"), 0);
    for i in 1..=3 {
        lab.feed("web-1", &ssh_invalid(OWNER, "opp"), i * 4);
    }
    for i in 4..=6 {
        lab.feed("web-1", &ssh_fail(OWNER, "op"), i * 4);
    }
    lab.feed("web-1", &ssh_ok(OWNER, "op"), 30)
        .feed("web-1", &fields(&[("decoder", "sudo"), ("message", "op : 3 incorrect password attempts")]), 40)
        .feed("web-1", &sudo_ok(), 50)
        .feed("web-1", &process("1000"), 55)
        .feed("db-1", &ssh_ok(OWNER, "op"), 70)
        .feed("db-2", &ssh_ok(OWNER, "op"), 80);
    lab.quiet("mistyped logins and one mistyped sudo");
}

#[test]
fn single_service_brute_force_stays_with_the_typed_rules() {
    let mut lab = Lab::new();
    for i in 0..500 {
        lab.feed("web-1", &ssh_invalid(ATTACKER, &format!("user{i}")), i / 4);
    }
    lab.quiet("one service on one machine");
    assert!(lab.matched.contains(&5712), "the existing brute-force rule still names it");
}

#[test]
fn one_machines_port_scan_and_one_port_sweep_stay_with_the_typed_rules() {
    let mut lab = Lab::new();
    for i in 0..100 {
        lab.feed("web-1", &block(ATTACKER, "203.0.113.10", 30_000 + i), u64::from(i / 10));
    }
    lab.quiet("ports of one machine");
    assert!(lab.matched.contains(&100761));
    // A television looking for something to play on, across the network.
    let mut lab = Lab::new();
    for host in 1..=30 {
        for port in [8008, 8009] {
            lab.feed(&format!("host-{host}"), &block(OWNER, &format!("203.0.113.{host}"), port), host / 10);
        }
    }
    lab.quiet("device discovery");
}

#[test]
fn late_packets_of_closed_connections_are_quiet() {
    let mut lab = Lab::new();
    for (i, flags) in ["ACK FIN", "ACK RST", "RST", "ACK PSH FIN"].iter().cycle().take(64).enumerate() {
        let host = i % 4;
        let record = block_flags("203.0.113.200", &format!("192.0.2.{}", host + 1), 33_000 + i as u16, flags);
        lab.feed(&format!("host-{host}"), &record, i as u64 / 8);
    }
    lab.quiet("a busy server's late packets");
}

#[test]
fn background_noise_is_quiet() {
    let mut lab = Lab::new();
    for i in 0..4000_u64 {
        // Many sources once each, and one patient source at one new thing every ten seconds.
        let src = format!("2001:db8::{:x}", i + 1);
        lab.feed("edge", &block(&src, "203.0.113.10", (i % 1000) as u16 + 1), i / 4);
        if i % 40 == 0 {
            let host = i / 40 % 5;
            let port = (i / 40) as u16 + 1000;
            lab.feed(&format!("host-{host}"), &block(ATTACKER, &format!("203.0.113.{host}"), port), i / 4);
        }
    }
    lab.quiet("background noise");
}

#[test]
fn people_using_consoles_are_quiet() {
    let mut lab = Lab::new();
    for (i, url) in ["/login", "/admin", "/admin/users", "/admin/roles", "/manager", "/console", "/api2/json"]
        .iter()
        .cycle()
        .take(70)
        .enumerate()
    {
        let status = ["200", "304"][i % 2];
        lab.feed("web-1", &web(OWNER, url, status), i as u64 / 4);
    }
    // A signed-out session: sent to the login page, which refuses once.
    lab.feed("web-1", &web(OWNER, "/admin", "302"), 20).feed("web-1", &web(OWNER, "/login", "401"), 21);
    // Broken links and missing pictures.
    for i in 0..40 {
        lab.feed("web-1", &web(OWNER, &format!("/images/{i}.png"), "404"), 22);
    }
    lab.quiet("a person at work");
}

#[test]
fn container_shells_alone_are_quiet() {
    let mut lab = Lab::new();
    for i in 0..200 {
        lab.feed("docker-1", &process("1000"), i * 5);
    }
    lab.feed("docker-1", &sudo_denied(), 1001).feed("docker-1", &process("1000"), 1002);
    lab.quiet("health-check shells and one refusal");
}

#[test]
fn owner_named_sources_are_dropped_and_bounded() {
    let owner: IpAddr = ATTACKER.parse().unwrap();
    let mut lab = Lab::new();
    lab.agentic = AgenticCorrelator::new().with_ignored_sources([owner, owner]).unwrap();
    for (i, record) in mixed_burst().iter().enumerate() {
        lab.feed("web-1", record, i as u64);
    }
    lab.quiet("an approved scanner");
    let many = (0..=MAX_IGNORED_SOURCES as u32).map(|i| IpAddr::V4(Ipv4Addr::from(i + 1)));
    assert!(AgenticCorrelator::new().with_ignored_sources(many).is_err());
}

// --- Evasion ---------------------------------------------------------------------------------

/// The exact name wins over one that differs only in case, and a name
/// present only in another case is still read.
#[test]
fn field_name_case_neither_hides_nor_shadows() {
    let detect = |change: &dyn Fn(&mut Fields)| {
        let mut lab = Lab::new();
        for (i, record) in mixed_burst().iter().enumerate() {
            let mut record = record.clone();
            // As the engine decided the plain record, with the fields the correlator reads changed.
            let matched = lab.engine.evaluate(&event("web-1", &record), T + i as u64).unwrap();
            change(&mut record);
            let judged = event("web-1", &record);
            lab.found.extend(lab.agentic.observe(&judged, matched, T + i as u64, T + i as u64).unwrap());
        }
        lab.found
    };
    let upper = detect(&|r| r.iter_mut().for_each(|(k, _)| *k = k.to_ascii_uppercase()));
    assert_eq!(upper.iter().map(|f| f.code).collect::<Vec<_>>(), [RECON], "names only in another case");
    // A decoy sorts first ("SRCIP" < "srcip") and changes each time.
    let shadowed = detect(&|r| {
        let decoy = format!("192.0.2.{}", r.len() + r.iter().map(|(_, v)| v.len()).sum::<usize>() % 200);
        r.push(("SRCIP".into(), decoy));
        r.push(("DSTPORT".into(), "0".into()));
        r.push(("STATUS".into(), "200".into()));
        r.push(("URL".into(), "/metrics".into()));
    });
    assert_eq!(shadowed.iter().map(|f| (f.code, f.source)).collect::<Vec<_>>(), [(RECON, ATTACKER.parse().ok())]);
}

#[test]
fn unusable_sources_are_ignored() {
    for src in ["", "unknown", "127.0.0.1", "0.0.0.0", "::1", "::", "224.0.0.1", "255.255.255.255", "ff02::1"] {
        let mut lab = Lab::new();
        for (i, record) in mixed_burst().iter().enumerate() {
            let mut record = record.clone();
            record.iter_mut().filter(|(k, _)| k == "srcip").for_each(|(_, v)| *v = src.to_owned());
            lab.feed("web-1", &record, i as u64);
        }
        lab.quiet(src);
        assert_eq!(lab.agentic.source_len(), 0, "{src}");
    }
}

/// Padding the burst with one endless kind of probe does not push the others out.
#[test]
fn padding_does_not_hide_the_variety() {
    let mut lab = Lab::new();
    for i in 0..3 {
        lab.feed(&format!("host-{i}"), &block(ATTACKER, &format!("203.0.113.{i}"), 5000 + i as u16), 0);
    }
    for i in 0..200 {
        lab.feed("web-1", &web(ATTACKER, &format!("/x{i}?q=union+select+1"), "404"), 1);
    }
    assert_eq!(lab.codes(), [RECON]);
    // And consoles between two hundred other ports.
    let mut lab = Lab::new();
    for i in 0..200_u16 {
        let port = if i % 40 == 0 { [2375, 6443, 8006, 10250, 11434][usize::from(i / 40)] } else { 30_000 + i };
        lab.feed("web-1", &block(ATTACKER, "203.0.113.10", port), u64::from(i / 10));
    }
    assert_eq!(lab.codes(), [CONTROL]);
}

/// A run of guesses longer than the memory for it, and a spray of accounts, hide nothing.
#[test]
fn a_long_guessing_run_does_not_hide_the_movement() {
    let mut lab = Lab::new();
    for i in 0..400 {
        lab.feed("web-1", &ssh_fail(ATTACKER, &format!("user{i}")), i / 4);
    }
    lab.feed("db-1", &ssh_fail(ATTACKER, "svc"), 101);
    for i in 0..10 {
        lab.feed("web-1", &ssh_fail(ATTACKER, &format!("more{i}")), 102);
    }
    lab.feed("db-2", &ssh_fail(ATTACKER, "svc"), 103);
    assert_eq!(lab.codes(), [CHAIN]);
}

#[test]
fn a_clock_in_the_future_cannot_pin_or_poison() {
    let mut lab = Lab::new();
    let record = block(ATTACKER, "203.0.113.10", 1);
    let judged = event("skewed", &record);
    let matched = lab.engine.evaluate(&judged, T).unwrap();
    for ahead in [1, 1_000_000, u64::MAX - T] {
        assert!(lab.agentic.observe(&judged, matched, T + ahead, T).unwrap().is_empty());
    }
    for (i, record) in mixed_burst().iter().enumerate() {
        lab.feed("web-1", record, i as u64);
    }
    assert_eq!(lab.codes(), [RECON]);
    assert!(lab.found[0].last_seconds <= T + 8);
    assert!(lab.agentic.observe(&judged, matched, T, u64::MAX).is_err(), "no such manager's clock");
    // A machine whose clock runs ahead is judged at the manager's time, not at its own.
    let mut lab = Lab::new();
    for (i, record) in mixed_burst().iter().enumerate() {
        let judged = event("skewed", record);
        let now = T + i as u64;
        let matched = lab.engine.evaluate(&judged, now).unwrap();
        lab.found.extend(lab.agentic.observe(&judged, matched, now + 1000 * i as u64, now).unwrap());
    }
    assert_eq!((lab.codes().as_slice(), lab.found[0].last_seconds), ([RECON].as_slice(), T + 7));
}

/// The manager's clock ran far ahead and was set right. What was kept from the time ahead must not
/// hold its places, or stand for the newest of its kind, until the clock has caught up.
#[test]
fn the_managers_clock_set_back_does_not_blind_the_rules() {
    const AHEAD: u64 = T + 1_000_000;
    fn see(a: &mut AgenticCorrelator, asset: &str, record: &Fields, id: u32, at: u64) -> Vec<&'static str> {
        let matched = Some(RuleMatch { id, level: 5, log: true });
        a.observe(&event(asset, record), matched, at, at).unwrap().iter().map(|f| f.code).collect()
    }
    // The same source, with every list of it full: failed logins, then other machines.
    let mut a = AgenticCorrelator::new();
    for i in 0..64 {
        see(&mut a, &format!("old-{}", i % 16), &ssh_fail(ATTACKER, &format!("u{i}")), 5716, AHEAD + i);
    }
    let mut codes = Vec::new();
    for i in 0..8 {
        codes.extend(see(&mut a, "web-1", &ssh_fail(ATTACKER, &format!("u{i}")), 5716, T + i));
    }
    assert!(codes.is_empty(), "{codes:?}");
    codes.extend(see(&mut a, "db-1", &ssh_fail(ATTACKER, "svc"), 5716, T + 8));
    codes.extend(see(&mut a, "db-2", &ssh_fail(ATTACKER, "svc"), 5716, T + 9));
    assert_eq!(codes, [CHAIN]);
    // The burst rules, with the surfaces full, and then with the same surfaces as before.
    const CONSOLES: [u16; 5] = [8006, 10250, 2379, 5900, 9090];
    for same in [false, true] {
        let mut a = AgenticCorrelator::new();
        for i in 0..64 {
            see(&mut a, "old", &block(ATTACKER, &format!("203.0.113.{}", 100 + i), 20_000 + i), 100760, AHEAD);
        }
        let mut probe = |start| -> Vec<_> {
            let one = |(i, port)| see(&mut a, "edge", &block(ATTACKER, "203.0.113.10", port), 100760, start + i as u64);
            CONSOLES.into_iter().enumerate().flat_map(one).collect()
        };
        if same {
            assert_eq!(probe(AHEAD + 60), [CONTROL]);
        }
        assert_eq!(probe(T), [CONTROL]);
    }
    // Sources of the time ahead, against a new one among others.
    let mut a = AgenticCorrelator::new();
    for i in 0..MAX_SOURCES as u32 {
        for port in 1..=4 {
            let src = Ipv4Addr::from(0x0B00_0000 + i).to_string();
            see(&mut a, "edge", &block(&src, "203.0.113.10", port), 100760, AHEAD);
        }
    }
    let mut codes = Vec::new();
    for (i, port) in CONSOLES.into_iter().enumerate() {
        codes.extend(see(&mut a, "edge", &block(ATTACKER, "203.0.113.10", port), 100760, T + i as u64));
        let other = Ipv4Addr::from(0x0C00_0000 + i as u32).to_string();
        see(&mut a, "edge", &block(&other, "203.0.113.10", 1), 100760, T + i as u64);
    }
    assert_eq!(codes, [CONTROL]);
    // One machine: refusals and a process, then a guessed login and a step up.
    let mut a = AgenticCorrelator::new();
    see(&mut a, "web-1", &web_shell(), 100742, AHEAD);
    for i in 0..3 {
        see(&mut a, "web-1", &sudo_denied(), 5405, T + i);
    }
    assert_eq!(see(&mut a, "web-1", &web_shell(), 100742, T + 3), [CHAIN]);
    let mut a = AgenticCorrelator::new();
    for start in [AHEAD, T] {
        for i in 0..8 {
            see(&mut a, "web-1", &ssh_fail(ATTACKER, &format!("u{i}")), 5716, start + i);
        }
        see(&mut a, "web-1", &ssh_ok(ATTACKER, "svc"), 5715, start + 8);
    }
    assert_eq!(see(&mut a, "web-1", &sudo_denied(), 5405, T + 9), [CHAIN]);
}

/// A login of the time ahead is not one of now: a machine only tried since is not reached.
#[test]
fn a_login_of_the_time_ahead_is_not_carried_over() {
    for (start, techniques) in [(T + 1_000_000, &["T1110"][..]), (T, &["T1110", "T1021"][..])] {
        let mut a = AgenticCorrelator::new();
        let mut see = |asset: &str, record: &Fields, id, at| {
            a.observe(&event(asset, record), Some(RuleMatch { id, level: 5, log: true }), at, at).unwrap()
        };
        see("db-1", &ssh_ok(ATTACKER, "svc"), 5715, start);
        for i in 0..8 {
            assert!(see("web-1", &ssh_fail(ATTACKER, &format!("u{i}")), 5716, T + 1 + i).is_empty());
        }
        see("db-1", &ssh_fail(ATTACKER, "svc"), 5716, T + 10);
        let found = see("db-2", &ssh_fail(ATTACKER, "svc"), 5716, T + 11);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].code, found[0].techniques.as_slice()), (CHAIN, techniques), "login at {start}");
    }
}

/// A backlog that arrives at once is judged at its own times: it neither makes a burst that
/// did not happen nor loses one that did.
#[test]
fn a_backlog_is_judged_at_its_own_times() {
    for (gap, expected) in [(60, 0), (1, 1)] {
        let mut lab = Lab::new();
        for (i, record) in mixed_burst().iter().enumerate() {
            let judged = event("web-1", record);
            let matched = lab.engine.evaluate(&judged, T + 3600).unwrap();
            lab.found.extend(lab.agentic.observe(&judged, matched, T + gap * i as u64, T + 3600).unwrap());
        }
        assert_eq!(lab.found.len(), expected, "one record every {gap} s");
    }
}

// --- Bounds ----------------------------------------------------------------------------------

#[test]
fn a_flood_of_forged_sources_is_bounded_and_does_not_hide_the_real_one() {
    let mut lab = Lab::new();
    let mut burst = mixed_burst().into_iter();
    for i in 0..20_000_u32 {
        let src = Ipv4Addr::from(0x0B00_0000 + i).to_string();
        let record = block(&src, "203.0.113.10", (i % 60_000) as u16 + 1);
        let judged = event("edge", &record);
        // The engine's result for a refused connection; the flood is on the correlator.
        let matched = Some(RuleMatch { id: 100760, level: 3, log: false });
        let at = T + u64::from(i / 1000);
        lab.found.extend(lab.agentic.observe(&judged, matched, at, at).unwrap());
        // The real source at work: two signals, then one after every two thousand forged
        // sources, which is many times the table.
        let due = if i == 0 { 2 } else { usize::from(i % 2000 == 1999) };
        for record in burst.by_ref().take(due) {
            lab.feed("web-1", &record, u64::from(i / 1000));
        }
        assert!(lab.agentic.source_len() <= MAX_SOURCES);
    }
    assert!(lab.agentic.counters.source_evictions > 19_000);
    assert!(lab.agentic.state_bytes() <= STATE_BYTES, "{} > {STATE_BYTES}", lab.agentic.state_bytes());
    assert_eq!(lab.codes(), [RECON]);
    assert_eq!(lab.found[0].source, ATTACKER.parse().ok());
}

/// Sources that once held much evidence do not keep the table for ever.
#[test]
fn quiet_sources_give_way_to_new_ones() {
    let mut lab = Lab::new();
    for i in 0..MAX_SOURCES as u32 {
        for port in 1..=4 {
            lab.feed("edge", &block(&Ipv4Addr::from(0x0B00_0000 + i).to_string(), "203.0.113.10", port), 0);
        }
    }
    assert_eq!(lab.agentic.source_len(), MAX_SOURCES);
    let later = CHAIN_SECONDS + 1;
    let mut noise = (0..).map(|i| Ipv4Addr::from(0x0C00_0000 + i).to_string());
    for (i, record) in mixed_burst().iter().enumerate() {
        lab.feed("edge", &block(&noise.next().unwrap(), "203.0.113.10", 1), later + i as u64);
        lab.feed("web-1", record, later + i as u64);
    }
    assert_eq!(lab.codes(), [RECON]);
}

#[test]
fn full_tables_stay_within_the_stated_bytes() {
    let mut agentic = AgenticCorrelator::new();
    let ids = [(100760, 3), (5710, 5), (5715, 3)].map(|(id, level)| RuleMatch { id, level, log: true });
    for s in 0..MAX_SOURCES as u32 + 40 {
        let src = Ipv4Addr::from(0x0B00_0000 + s).to_string();
        for i in 0..80_u16 {
            let (asset, dst) = (format!("host-{i}"), format!("fd00::{i:x}"));
            let records = [block(&src, &dst, i + 1), ssh_invalid(&src, &asset), ssh_ok(&src, "x")];
            for (record, m) in records.iter().zip(ids) {
                let fields = record.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                agentic.observe(&RuleEvent { asset: &asset, fields }, Some(m), T + u64::from(i), T + 80).unwrap();
            }
        }
    }
    for i in 0..10_000 {
        let asset = format!("host-{i}");
        for at in 0..3 {
            agentic.observe_privilege_denied(&asset, T + at, T + 80).unwrap();
        }
    }
    for i in 0..40 {
        agentic.observe_privilege_denied("host-9999", T + i, T + 80).unwrap();
    }
    assert_eq!((agentic.source_len(), agentic.host_len()), (MAX_SOURCES, MAX_HOSTS));
    assert!(agentic.counters.source_evictions > 0 && agentic.counters.host_evictions > 0);
    assert!(agentic.counters.entry_evictions > 0);
    assert!(agentic.state_bytes() <= STATE_BYTES, "{} > {STATE_BYTES}", agentic.state_bytes());
}

#[test]
fn findings_are_limited_and_the_rest_counted() {
    let mut lab = Lab::new();
    let sources = FINDINGS_PER_MINUTE + 10;
    for i in 0..sources {
        let src = format!("2001:db8::{:x}", i + 1);
        for (j, record) in mixed_burst().iter().take(RECON_SURFACES).enumerate() {
            let mut record = record.clone();
            record.iter_mut().filter(|(k, _)| k == "srcip").for_each(|(_, v)| v.clone_from(&src));
            lab.feed("web-1", &record, 10 + j as u64 / 8);
        }
    }
    assert_eq!(lab.found.len(), FINDINGS_PER_MINUTE as usize);
    assert_eq!(lab.agentic.counters.suppressed_findings, 10);
    // Another rule has its own limit, and a source left unnamed is named once there is room.
    guesses(&mut lab, "web-1", 11);
    lab.feed("db-1", &ssh_ok(ATTACKER, "svc"), 20).feed("db-2", &ssh_ok(ATTACKER, "svc"), 20);
    assert_eq!(lab.codes().last(), Some(&CHAIN));
    for (j, record) in mixed_burst().iter().enumerate() {
        let mut record = record.clone();
        let src = format!("2001:db8::{sources:x}");
        record.iter_mut().filter(|(k, _)| k == "srcip").for_each(|(_, v)| v.clone_from(&src));
        lab.feed("web-1", &record, 80 + j as u64);
    }
    assert_eq!(lab.codes().last(), Some(&RECON));
}

// --- Saved state -------------------------------------------------------------------------------

fn through_text(s: &AgenticSnapshot) -> AgenticSnapshot {
    serde_json::from_str(&serde_json::to_string(s).unwrap()).unwrap()
}

/// A restart in the middle of each scenario changes nothing.
#[test]
fn a_restart_keeps_every_lead_up() {
    let mut chain: Vec<(&str, Fields)> = (0..CHAIN_FAILURES).map(|_| ("web-1", ssh_fail(ATTACKER, "svc"))).collect();
    chain.extend([("web-1", ssh_ok(ATTACKER, "svc")), ("web-1", sudo_denied()), ("web-1", sudo_denied())]);
    chain.extend([("web-1", sudo_denied()), ("web-1", web_shell()), ("db-1", ssh_ok(ATTACKER, "svc"))]);
    chain.push(("db-2", ssh_ok(ATTACKER, "svc")));
    let recon: Vec<_> = mixed_burst().into_iter().map(|r| ("web-1", r)).collect();
    for story in [chain, recon] {
        let mut whole = Lab::new();
        for (i, (asset, record)) in story.iter().enumerate() {
            whole.feed(asset, record, i as u64);
        }
        assert!(!whole.found.is_empty());
        for cut in 0..=story.len() {
            let mut lab = Lab::new();
            for (i, (asset, record)) in story.iter().enumerate() {
                if i == cut {
                    let saved = through_text(&lab.agentic.snapshot());
                    lab.agentic = AgenticCorrelator::new();
                    lab.agentic.restore(&saved, T + i as u64).unwrap();
                    assert_eq!(through_text(&lab.agentic.snapshot()).schema, AGENTIC_STATE_SCHEMA);
                }
                lab.feed(asset, record, i as u64);
            }
            assert_eq!(lab.found, whole.found, "restart before event {cut}");
        }
    }
}

/// The engine's own state is untouched: what older builds wrote still loads, and using the
/// correlator changes neither a result nor a byte of what the engine saves.
#[test]
fn engine_state_of_older_builds_loads_and_is_unchanged() {
    let v1 = r#"{"schema":"spudguard.detect-state.v1","first_seen":[["7375646f","616c696365","2f6578616d706c65"]],
        "history":[{"owner":5712,"expires":1800000120,"sid":5710,"time":1800000000,"marked":0,"asset":"web-1",
        "fields":{"srcip":"198.51.100.66"},"groups":["authentication_failed"]}],
        "cooldowns":[[5712,1799999990]],"coverage_gaps":2,"first_seen_evictions":1,"history_evictions":[[5712,1]]}"#;
    let v1: EngineSnapshot = serde_json::from_str(v1).unwrap();
    assert_eq!(v1.schema, STATE_SCHEMA);
    let mut engine = RuleEngine::new(baseline_rules().unwrap()).unwrap();
    let report = engine.restore(&v1, T + 1).unwrap();
    assert_eq!((report.first_seen_restored, report.history_restored, report.history_rejected), (1, 1, 0));
    assert_eq!(report.cooldowns_restored, 1);

    let v2 = r#"{"schema":"spudguard.detect-state.v2","first_seen":[],"history":[],"cooldowns":[],"coverage_gaps":0,
        "first_seen_evictions":0,"history_evictions":[],"event_time":{"window":30,
        "assets":[{"asset":"web-1","newest":1800000000,"released":null}],"late_events":1,"forced_releases":0,
        "asset_evictions":0,"ahead_events":0}}"#;
    let v2: EngineSnapshot = serde_json::from_str(v2).unwrap();
    let mut timed = RuleEngine::new(baseline_rules().unwrap()).unwrap().with_event_time(30).unwrap();
    assert_eq!(timed.restore(&v2, T + 1).unwrap().asset_clocks_restored, 1);

    let mut lab = Lab::new();
    let mut alone = Vec::new();
    let mut engine = RuleEngine::new(baseline_rules().unwrap()).unwrap();
    for (i, record) in mixed_burst().iter().enumerate() {
        lab.feed("web-1", record, i as u64);
        let judged = event("web-1", record);
        alone.extend(engine.evaluate(&judged, T + i as u64).unwrap().map(|m| m.id));
    }
    assert_eq!(lab.matched, alone);
    let (beside, alone) = (lab.engine.snapshot(), engine.snapshot());
    assert_eq!(serde_json::to_string(&beside).unwrap(), serde_json::to_string(&alone).unwrap());
    let members: Vec<_> = serde_json::to_value(&beside).unwrap().as_object().unwrap().keys().cloned().collect();
    assert_eq!(members.len(), 7, "the v1 members and no more: {members:?}");
}

/// This state's first form, written out: a later build must keep reading it.
#[test]
fn the_first_saved_form_loads() {
    let text = r#"{"schema":"spudguard.agentic-state.v1","sources":[{"address":"198.51.100.66","seen":9,
        "arrived":1800000000,"surfaces":[{"class":"port","admin":true,"asset":5,"dst":"203.0.113.10","what":2375,
        "at":1800000000},{"class":"web","admin":false,"asset":5,"dst":null,"what":7,"at":1800000000}],
        "failures":[{"asset":5,"at":1800000000}],"touches":[{"asset":5,"dst":null,"login":false,"at":1800000000}],
        "fired":[null,1800000000,null]}],"hosts":[{"asset":5,"seen":8,"login":["198.51.100.66",1800000000],
        "denials":[1800000000],"audit_denials":[],"process":null,"fired":null}]}"#;
    let saved: AgenticSnapshot = serde_json::from_str(text).unwrap();
    assert_eq!(saved.counters, AgenticCounters::default(), "a state without counters reads as zero");
    let mut agentic = AgenticCorrelator::new();
    agentic.restore(&saved, T).unwrap();
    assert_eq!((agentic.source_len(), agentic.host_len()), (1, 1));
    let mut again = AgenticCorrelator::new();
    again.restore(&through_text(&agentic.snapshot()), T).unwrap();
    assert_eq!(again.snapshot(), agentic.snapshot());
}

#[test]
fn bad_saved_state_is_refused_whole() {
    let mut lab = Lab::new();
    for (i, record) in mixed_burst().iter().enumerate() {
        lab.feed("web-1", record, i as u64);
    }
    lab.feed("web-1", &sudo_denied(), 10);
    let good = serde_json::to_value(lab.agentic.snapshot()).unwrap();
    let refused = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut value = good.clone();
        change(&mut value);
        let Ok(saved) = serde_json::from_value::<AgenticSnapshot>(value) else { return true };
        let mut fresh = AgenticCorrelator::new();
        let refused = fresh.restore(&saved, T + 10).is_err();
        assert!(!refused || (fresh.source_len() == 0 && fresh.host_len() == 0));
        refused
    };
    assert!(!refused(&|_| {}));
    assert!(refused(&|v| v["schema"] = "spudguard.agentic-state.v9".into()));
    assert!(refused(&|v| v["unknown"] = 1.into()));
    assert!(refused(&|v| v["sources"][0]["address"] = "127.0.0.1".into()));
    assert!(refused(&|v| v["sources"][0]["address"] = "not an address".into()));
    let repeat = |v: &mut serde_json::Value, list: &str, n: usize| {
        let one = v[list][0].clone();
        v[list] = vec![one; n].into();
    };
    for list in ["sources", "hosts"] {
        assert!(refused(&|v| repeat(v, list, 2)), "{list} twice");
        assert!(refused(&|v| repeat(v, list, MAX_SOURCES + 1)), "{list} over the bound");
    }
    for (list, cap) in [("surfaces", SURFACES_PER_SOURCE), ("touches", TOUCHES_PER_SOURCE)] {
        assert!(refused(&|v| repeat(&mut v["sources"][0], list, cap + 1)), "{list} over the bound");
    }
    assert!(refused(&|v| v["hosts"][0]["denials"] = vec![T; DENIALS_PER_HOST + 1].into()));
    // Not a fresh correlator.
    assert!(lab.agentic.restore(&lab.agentic.snapshot(), T + 10).is_err());
    // A clock that went back: every time is pulled back and the state still works.
    let saved: AgenticSnapshot = serde_json::from_value(good.clone()).unwrap();
    let mut back = AgenticCorrelator::new();
    back.restore(&saved, T - 1000).unwrap();
    assert!(!serde_json::to_string(&back.snapshot()).unwrap().contains(&T.to_string()));
}

// --- Properties ----------------------------------------------------------------------------------

/// The burst with the engine's result for each record.
static DECIDED_BURST: LazyLock<Vec<(Fields, Option<RuleMatch>)>> = LazyLock::new(|| {
    let mut engine = RuleEngine::new(baseline_rules().unwrap()).unwrap();
    let decide = |record: Fields| {
        let fields = record.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let matched = engine.evaluate(&RuleEvent { asset: "web-1", fields }, T).unwrap();
        (record, matched)
    };
    mixed_burst().into_iter().map(decide).collect()
});

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

    /// The same signals in any order of arrival complete the same burst.
    #[test]
    fn arrival_order_does_not_matter(
        order in Just((0..8_usize).collect::<Vec<_>>()).prop_shuffle(),
        span in 1..60_u64,
    ) {
        let mut agentic = AgenticCorrelator::new();
        let mut found = 0;
        for i in order {
            let (record, matched) = &DECIDED_BURST[i];
            let judged = event("web-1", record);
            let at = T + span * i as u64 / 7;
            found += agentic.observe(&judged, *matched, at, T + 100).unwrap().len();
        }
        prop_assert_eq!(found, usize::from(span <= BURST_SECONDS));
    }

    /// Arbitrary fields, matches and times: no panic, no bound passed, and the state restores.
    #[test]
    fn arbitrary_events_stay_within_every_bound(
        events in prop::collection::vec(
            (
                prop::sample::select(vec![100760_u32, 100701, 5710, 5715, 100767, 100742, 100764, 31104, 1]),
                0..4_u8, "[0-9a-f:.]{0,12}", "[ -~]{0,40}", "[0-9]{0,6}", any::<u64>(), 0..2_000_000_000_u64,
            ),
            0..80,
        )
    ) {
        let mut agentic = AgenticCorrelator::new();
        for (id, host, ip, text, number, at, now) in &events {
            let asset = format!("host-{host}");
            let src = if host % 2 == 0 { ip.as_str() } else { ATTACKER };
            let decoder = if id % 2 == 0 { "web-log" } else { "sshd" };
            let fields = [
                ("decoder", decoder), ("srcip", src), ("dstip", ip.as_str()), ("dstport", number.as_str()),
                ("url", text.as_str()), ("status", number.as_str()), ("message", text.as_str()),
                ("srcuser", text.as_str()),
            ].into_iter().collect();
            let matched = Some(RuleMatch { id: *id, level: 3, log: true });
            for f in agentic.observe(&RuleEvent { asset: &asset, fields }, matched, *at, *now).unwrap() {
                prop_assert!(f.first_seconds <= f.last_seconds);
                prop_assert!(f.level >= f.rule.floor());
            }
        }
        prop_assert!(agentic.state_bytes() <= STATE_BYTES);
        let saved = through_text(&agentic.snapshot());
        let mut fresh = AgenticCorrelator::new();
        prop_assert!(fresh.restore(&saved, 2_000_000_000).is_ok());
        prop_assert_eq!(fresh.source_len(), agentic.source_len());
    }
}
