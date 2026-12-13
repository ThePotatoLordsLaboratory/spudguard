//! Tests of the host-block adapter: a fake nft for every refusal path, and the real nft inside
//! a private network namespace (`unshare -Urn`; touches no real firewall).

use super::*;
use ed25519_dalek::SigningKey;
use spud_proto::types::{CaseId, ManifestId};
use spud_response::auto::ActionClass;
use spud_response::auto::standing::{StandingAction, StandingManifest};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;

const MACHINE: &str = "guest-a.example.test";
const NOW: i64 = 1_800_000_000;

fn outside() -> Ipv4Addr {
    Ipv4Addr::new(203, 0, 113, 7)
}

#[derive(Default)]
struct Nonces(BTreeSet<ManifestId>);
impl NonceLedger for Nonces {
    fn consume(&mut self, id: ManifestId, _: &Sha256Hex) -> Result<(), Rejected> {
        if self.0.insert(id) { Ok(()) } else { Err(Rejected::new("manifest_replayed")) }
    }
}

/// A fake nft that keeps our table's state and prints what nft 1.1.7 prints.
#[derive(Default)]
struct FakeNft {
    present: bool,
    elements: Vec<(Ipv4Addr, u64)>,
    commands: Vec<String>,
    /// Print a different chain policy (a table of our name with another shape).
    odd_shape: bool,
    /// Report no element after an add (a failed read-back).
    lose_adds: bool,
    /// nft's error after the kernel took an add.
    add_error: Option<&'static str>,
    fail_deletes: bool,
    /// Print no time left for an element.
    endless: bool,
}

impl FakeNft {
    fn table_json(&self) -> String {
        let elems: Vec<String> = self
            .elements
            .iter()
            .map(|(a, t)| format!(r#"{{"elem":{{"val":"{a}","timeout":{t},"expires":{}}}}}"#, t.saturating_sub(1)))
            .collect();
        let elems: Vec<String> = match self.endless {
            true => elems.iter().map(|e| e.replace(r#","expires":899"#, "")).collect(),
            false => elems,
        };
        let elem = if elems.is_empty() { String::new() } else { format!(r#","elem":[{}]"#, elems.join(",")) };
        format!(
            r#"{{"nftables":[{{"metainfo":{{"version":"1.1.7","release_name":"x","json_schema_version":1}}}},{{"table":{{"family":"inet","name":"spudguard_block","handle":1}}}},{{"chain":{{"family":"inet","table":"spudguard_block","name":"input","handle":2,"type":"filter","hook":"input","prio":-10,"policy":"{}"}}}},{{"set":{{"family":"inet","name":"block4","table":"spudguard_block","type":"ipv4_addr","handle":1,"size":1,"count":{},"flags":["timeout"]{elem}}}}},{{"rule":{{"family":"inet","table":"spudguard_block","chain":"input","handle":3,"expr":[{{"match":{{"op":"==","left":{{"payload":{{"protocol":"ip","field":"saddr"}}}},"right":"@block4"}}}},{{"drop":null}}]}}}}]}}"#,
            if self.odd_shape { "drop" } else { "accept" },
            self.elements.len()
        )
    }
}

impl CommandBackend for FakeNft {
    fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
        validate_spec(spec)?;
        let argv: Vec<&str> = spec.argv.iter().map(String::as_str).collect();
        if argv == ARGV_TABLES {
            self.commands.push("list tables".into());
            let t = if self.present { r#",{"table":{"family":"inet","name":"spudguard_block","handle":1}}"# } else { "" };
            return Ok(format!(r#"{{"nftables":[{{"metainfo":{{"version":"1.1.7"}}}},{{"table":{{"family":"ip","name":"other","handle":9}}}}{t}]}}"#).into_bytes());
        }
        if argv == ARGV_TABLE {
            self.commands.push("list table".into());
            return if self.present { Ok(self.table_json().into_bytes()) } else { Err(Rejected::new("process_failed")) };
        }
        let text = String::from_utf8(spec.stdin.clone()).unwrap();
        self.commands.push(text.clone());
        if text.starts_with("create table") {
            if self.present {
                return Err(Rejected::new("process_failed"));
            }
            self.present = true;
        } else if let Some(rest) = text.strip_prefix("add element inet spudguard_block block4 { ") {
            let mut p = rest.split(' ');
            let a: Ipv4Addr = p.next().unwrap().parse().unwrap();
            assert_eq!(p.next(), Some("timeout"));
            let t: u64 = p.next().unwrap().trim_end_matches('s').parse().unwrap();
            if self.elements.len() as u64 >= SET_SIZE {
                return Err(Rejected::new("process_failed"));
            }
            if !self.lose_adds {
                self.elements.push((a, t));
            }
            if let Some(code) = self.add_error {
                return Err(Rejected::new(code));
            }
        } else if let Some(rest) = text.strip_prefix("delete element inet spudguard_block block4 { ") {
            let a: Ipv4Addr = rest.split(' ').next().unwrap().parse().unwrap();
            let before = self.elements.len();
            if !self.fail_deletes {
                self.elements.retain(|(e, _)| *e != a);
            }
            if before == self.elements.len() {
                return Err(Rejected::new("process_failed"));
            }
        } else {
            panic!("unexpected script {text}");
        }
        Ok(Vec::new())
    }
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}

fn ring() -> StandingKeyring {
    let mut r = StandingKeyring::new();
    r.pin("auto-1", key().verifying_key(), &[]).unwrap();
    r
}

fn block(addr: &str, seconds: u32, machine: &str) -> (Vec<u8>, SignatureEnvelope) {
    let m = StandingManifest {
        schema: standing::SCHEMA.into(),
        manifest_id: ManifestId::new_v4(),
        class: ActionClass::BlockAddress.code().into(),
        request_id: "req-1".into(),
        case_id: CaseId::new_v4(),
        evidence_digest: Sha256Hex::zero(),
        record_digest: Sha256Hex::zero(),
        action: StandingAction::BlockAddress { machine: machine.into(), address: addr.into(), seconds },
        signed_at: NOW,
        not_after: NOW + 90,
    };
    (m.canonical_bytes().unwrap(), m.sign(&key(), "auto-1").unwrap())
}

struct Env {
    _dir: tempfile::TempDir,
    slots: DaySlots,
    never: SiteAddresses,
    keys: StandingKeyring,
    nonces: Nonces,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let slots = DaySlots::open(dir.path()).unwrap();
        Env { _dir: dir, slots, never: SiteAddresses::empty_supplied(), keys: ring(), nonces: Nonces::default() }
    }
    fn apply(&mut self, raw: &[u8], env: &SignatureEnvelope, nft: &mut dyn CommandBackend, switch: Switch, now: i64) -> Result<BlockReceipt, Rejected> {
        let mut ctx = HostContext {
            machine: MACHINE,
            switch,
            keys: &self.keys,
            now,
            time_trusted: true,
            nonces: &mut self.nonces,
            never: &self.never,
            day_slots: &self.slots,
            max_block_seconds: MAX_BLOCK_SECONDS,
        };
        admit_and_block(raw, env, &mut ctx, nft)
    }
    fn guarded(&mut self, raw: &[u8], env: &SignatureEnvelope, nft: &mut dyn CommandBackend, gate: &mut BreakerGate) -> Result<BlockReceipt, Rejected> {
        let mut ctx = HostContext {
            machine: MACHINE,
            switch: Switch::On,
            keys: &self.keys,
            now: NOW,
            time_trusted: true,
            nonces: &mut self.nonces,
            never: &self.never,
            day_slots: &self.slots,
            max_block_seconds: MAX_BLOCK_SECONDS,
        };
        admit_and_block_guarded(raw, env, &mut ctx, nft, Some(gate))
    }
}

#[test]
fn a_block_creates_only_its_own_table_and_carries_its_timeout() {
    let mut e = Env::new();
    let mut nft = FakeNft::default();
    let (raw, env) = block("203.0.113.7", 900, MACHINE);
    let r = e.apply(&raw, &env, &mut nft, Switch::On, NOW).unwrap();
    assert_eq!((r.address, r.seconds, r.ends_at), (outside(), 900, NOW + 900));
    assert_eq!(nft.elements, vec![(outside(), 900)]);
    // Every command names only our table.
    for c in &nft.commands {
        assert!(c.starts_with("list") || c.contains("inet spudguard_block"), "{c}");
    }
    assert!(nft.commands.iter().any(|c| c.starts_with("create table inet spudguard_block")));
    // Removing is always allowed, needs no signature, and is idempotent.
    assert_eq!(unblock(&mut nft, outside()).unwrap(), Unblocked::Removed);
    assert_eq!(unblock(&mut nft, outside()).unwrap(), Unblocked::AlreadyGone);
    assert_eq!(unblock(&mut FakeNft::default(), outside()).unwrap(), Unblocked::AlreadyGone);
    // Removing even a forbidden address is allowed (it can only make things safer).
    assert_eq!(unblock(&mut nft, Ipv4Addr::new(127, 0, 0, 1)).unwrap(), Unblocked::AlreadyGone);
}

#[test]
fn refusals_happen_before_the_firewall_changes() {
    // Switched off, replayed, expired, another machine, too long, forbidden addresses.
    let mut e = Env::new();
    let (raw, env) = block("203.0.113.7", 900, MACHINE);
    let mut nft = FakeNft::default();
    assert_eq!(e.apply(&raw, &env, &mut nft, Switch::Off, NOW).unwrap_err().code(), "automation_switched_off");
    assert_eq!(e.apply(&raw, &env, &mut nft, Switch::On, NOW + 90).unwrap_err().code(), "standing_expired_or_early");
    assert!(nft.commands.is_empty());
    let (raw, env) = block("203.0.113.7", 901, MACHINE);
    assert_eq!(e.apply(&raw, &env, &mut nft, Switch::On, NOW).unwrap_err().code(), "standing_seconds_out_of_range");
    let (raw, env) = block("203.0.113.7", 900, "other.example.test");
    assert_eq!(e.apply(&raw, &env, &mut nft, Switch::On, NOW).unwrap_err().code(), "standing_wrong_machine");
    for a in [Ipv4Addr::new(10, 2, 3, 4), Ipv4Addr::new(172, 16, 9, 9), Ipv4Addr::new(192, 168, 50, 1), Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(169, 254, 9, 9), Ipv4Addr::new(100, 80, 0, 1), Ipv4Addr::new(239, 1, 1, 1), Ipv4Addr::new(0, 1, 2, 3)] {
        let (raw, env) = block(&a.to_string(), 900, MACHINE);
        assert_eq!(e.apply(&raw, &env, &mut nft, Switch::On, NOW).unwrap_err().code(), "standing_address_refused", "{a}");
    }
    assert!(nft.commands.is_empty(), "nothing ran: {:?}", nft.commands);
    // This machine's own lists.
    let lists: [fn(&mut SiteAddresses); 8] = [
        |s| s.gateways = Some(vec![outside()]),
        |s| s.name_servers = Some(vec![outside()]),
        |s| s.time_sources = Some(vec![outside()]),
        |s| s.notification_route = Some(vec![outside()]),
        |s| s.management = Some(vec!["203.0.113.0/24".parse().unwrap()]),
        |s| s.approved_machines = Some(vec![outside()]),
        |s| s.site_networks = Some(vec!["203.0.113.0/28".parse().unwrap()]),
        |s| s.owner_sessions = Some(vec![outside()]),
    ];
    for set in lists {
        let mut e = Env::new();
        set(&mut e.never);
        let (raw, env) = block("203.0.113.7", 900, MACHINE);
        assert!(e.apply(&raw, &env, &mut nft, Switch::On, NOW).unwrap_err().code().starts_with("address_"));
    }
    let mut e = Env::new();
    e.never.owner_sessions = None;
    let (raw, env) = block("203.0.113.7", 900, MACHINE);
    assert_eq!(e.apply(&raw, &env, &mut nft, Switch::On, NOW).unwrap_err().code(), "address_list_not_supplied");
    assert!(nft.commands.is_empty());
}

#[test]
fn replay_one_at_a_time_and_one_a_day() {
    let mut e = Env::new();
    let mut nft = FakeNft::default();
    let (raw, env) = block("203.0.113.7", 900, MACHINE);
    e.apply(&raw, &env, &mut nft, Switch::On, NOW).unwrap();
    assert_eq!(e.apply(&raw, &env, &mut nft, Switch::On, NOW + 1).unwrap_err().code(), "manifest_replayed");
    // Another address while one is in force.
    let (raw2, env2) = block("203.0.113.8", 900, MACHINE);
    assert_eq!(e.apply(&raw2, &env2, &mut nft, Switch::On, NOW + 2).unwrap_err().code(), "block_already_active");
    // After it ends, still refused the same day; the slot is never given back.
    nft.elements.clear();
    let (raw3, env3) = block("203.0.113.9", 900, MACHINE);
    assert_eq!(e.apply(&raw3, &env3, &mut nft, Switch::On, NOW + 3).unwrap_err().code(), "block_daily_limit");
    assert!(nft.elements.is_empty());
    // The next day it is allowed again.
    let next_day = NOW + 86_400;
    let m = {
        let mut m = StandingManifest::parse(&raw3).unwrap();
        m.manifest_id = ManifestId::new_v4();
        m.signed_at = next_day;
        m.not_after = next_day + 90;
        m
    };
    let (raw4, env4) = (m.canonical_bytes().unwrap(), m.sign(&key(), "auto-1").unwrap());
    e.apply(&raw4, &env4, &mut nft, Switch::On, next_day).unwrap();
    // Old slots are pruned; the newest taken one is kept whatever the clock says, and no day
    // before it can be taken.
    assert_eq!(e.slots.prune(ledger_day(next_day) + 3).unwrap(), 1);
    let zero = Sha256Hex::zero();
    assert_eq!(e.slots.take(ledger_day(next_day), &zero).unwrap_err().code(), "block_daily_limit");
    assert_eq!(e.slots.take(ledger_day(NOW), &zero).unwrap_err().code(), "block_clock_behind_day_slots");
}

fn ledger_day(t: i64) -> i64 {
    t.div_euclid(86_400)
}

#[test]
fn a_table_of_another_shape_is_refused_and_left_alone() {
    let mut e = Env::new();
    let mut nft = FakeNft { present: true, odd_shape: true, ..Default::default() };
    let (raw, env) = block("203.0.113.7", 900, MACHINE);
    assert_eq!(e.apply(&raw, &env, &mut nft, Switch::On, NOW).unwrap_err().code(), "hostblock_table_unexpected");
    assert!(nft.commands.iter().all(|c| c.starts_with("list")), "{:?}", nft.commands);
}

#[test]
fn a_failed_read_back_takes_the_element_out_again() {
    let mut e = Env::new();
    let mut nft = FakeNft { lose_adds: true, ..Default::default() };
    let (raw, env) = block("203.0.113.7", 900, MACHINE);
    assert_eq!(e.apply(&raw, &env, &mut nft, Switch::On, NOW).unwrap_err().code(), "block_readback_failed");
    assert!(nft.elements.is_empty());
}

#[test]
fn an_add_that_is_not_certain_is_taken_out_again_or_said() {
    // nft failed after the kernel took the element; or the element reads back with no end.
    for (add_error, endless, code) in [(Some("process_timeout"), false, "process_timeout"), (None, true, "block_readback_failed")] {
        for fail_deletes in [false, true] {
            let mut e = Env::new();
            let mut nft = FakeNft { add_error, endless, fail_deletes, ..Default::default() };
            let (raw, env) = block("203.0.113.7", 900, MACHINE);
            let got = e.apply(&raw, &env, &mut nft, Switch::On, NOW).unwrap_err().code();
            assert_eq!(got, if fail_deletes { "block_may_be_in_force" } else { code });
            assert_eq!(nft.elements.is_empty(), !fail_deletes);
        }
    }
}

#[test]
fn only_the_fixed_commands_can_run() {
    let ok = |argv: &[&str], stdin: &str| validate_spec(&spec(argv, stdin.as_bytes().to_vec())).is_ok();
    assert!(ok(&ARGV_TABLES, ""));
    assert!(ok(&ARGV_TABLE, ""));
    assert!(ok(&ARGV_APPLY, &create_script()));
    assert!(ok(&ARGV_APPLY, &add_script(outside(), 900)));
    assert!(ok(&ARGV_APPLY, &delete_script(outside())));
    for (argv, stdin) in [
        (&["-f", "-"][..], "flush ruleset\n"),
        (&["-f", "-"][..], "delete table inet spudguard_block\n"),
        (&["-f", "-"][..], "add element inet filter blocklist { 203.0.113.7 }\n"),
        (&["-f", "-"][..], "add rule inet other input drop # inet spudguard_block\n"),
        (&["-f", "-"][..], ""),
        (&["list", "ruleset"][..], ""),
        (&["-j", "list", "table", "inet", "filter"][..], ""),
        (&["-j", "list", "tables"][..], "x"),
        (&["-f", "-"][..], "add element inet spudguard_block block4 { 203.0.113.7 timeout 901s }\n"),
        (&["-f", "-"][..], "add element inet spudguard_block block4 { 203.0.113.7 }\n"),
        (&["-f", "-"][..], "add element inet spudguard_block block4 { 203.0.113.7 timeout 900s }\nflush ruleset\n"),
        (&["-f", "-"][..], "delete element inet spudguard_block block4 { 203.0.113.0/24 }\n"),
    ] {
        assert!(!ok(argv, stdin), "{argv:?} {stdin}");
    }
}

#[test]
fn parses_the_real_nft_output() {
    // Captured from nft 1.1.7 in a private namespace.
    let raw = br#"{"nftables": [{"metainfo": {"version": "1.1.7", "release_name": "Commodore Bullmoose #8", "json_schema_version": 1}}, {"table": {"family": "inet", "name": "spudguard_block", "handle": 1}}, {"chain": {"family": "inet", "table": "spudguard_block", "name": "input", "handle": 2, "type": "filter", "hook": "input", "prio": -10, "policy": "accept"}}, {"set": {"family": "inet", "name": "block4", "table": "spudguard_block", "type": "ipv4_addr", "handle": 1, "size": 1, "count": 1, "flags": ["timeout"], "elem": [{"elem": {"val": "203.0.113.5", "timeout": 900, "expires": 899}}]}}, {"rule": {"family": "inet", "table": "spudguard_block", "chain": "input", "handle": 3, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@block4"}}, {"drop": null}]}}]}"#;
    let els = parse_table(raw).unwrap();
    assert_eq!(els, vec![Element { address: Ipv4Addr::new(203, 0, 113, 5), timeout: 900, expires: 899 }]);
    // An extra rule, another set or an element without a timeout is another shape.
    let extra = String::from_utf8(raw.to_vec()).unwrap().replace(r#"]}"#, r#",{"rule": {"family": "inet", "table": "spudguard_block", "chain": "input", "handle": 4, "expr": [{"accept": null}]}}]}"#);
    assert!(parse_table(extra.as_bytes()).is_err());
    let no_timeout = String::from_utf8(raw.to_vec()).unwrap().replace(r#"{"elem": {"val": "203.0.113.5", "timeout": 900, "expires": 899}}"#, r#""203.0.113.5""#);
    assert!(parse_table(no_timeout.as_bytes()).is_err());
    let bigger = String::from_utf8(raw.to_vec()).unwrap().replace(r#""size": 1"#, r#""size": 65535"#);
    assert!(parse_table(bigger.as_bytes()).is_err());
    assert!(parse_table(b"{}").is_err());
    assert!(parse_table_present(br#"{"nftables":[{"table":{"family":"ip","name":"spudguard_block","handle":1}}]}"#).is_ok_and(|p| !p));
}

#[test]
fn local_facts_fail_closed() {
    let full = "gateway none\nname_server 203.0.113.53\ntime_source none\nnotification_route 198.51.100.20\nmanagement 198.51.100.0/28\napproved_machine none\nsite_network 198.51.100.0/24\nowner_session none\n";
    let s = parse_never_file(full).unwrap();
    assert_eq!(s.name_servers, Some(vec![Ipv4Addr::new(203, 0, 113, 53)]));
    assert_eq!(parse_never_file("gateway none\n").unwrap_err().code(), "never_file_incomplete");
    for bad in ["gateway\n", "gateway 203.0.113.1 extra\n", "printer 203.0.113.1\n", "management 198.51.100.1/24\n", "gateway 203.0.113.01\n"] {
        assert!(parse_never_file(&format!("{full}{bad}")).is_err(), "{bad}");
    }
    assert_eq!(parse_resolv_conf("# x\nnameserver 203.0.113.53\nnameserver ::1\nsearch example.test\n"), vec![Ipv4Addr::new(203, 0, 113, 53)]);
    assert_eq!(parse_resolv_conf("nameserver ::ffff:203.0.113.53\nnameserver 2001:db8::1\n"), vec![Ipv4Addr::new(203, 0, 113, 53)]);
    let route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\neth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
    assert_eq!(parse_proc_route(route).unwrap(), vec![Ipv4Addr::new(192, 168, 0, 1)]);
    assert!(parse_proc_route("nonsense\n").is_err());
    // Login records: one session from an outside address, one from a local terminal.
    let mut raw = vec![0u8; UTMP_RECORD * 2];
    raw[0..2].copy_from_slice(&UTMP_USER_PROCESS.to_ne_bytes());
    raw[348..352].copy_from_slice(&[203, 0, 113, 9]);
    raw[UTMP_RECORD..UTMP_RECORD + 2].copy_from_slice(&UTMP_USER_PROCESS.to_ne_bytes());
    raw[UTMP_RECORD + 76..UTMP_RECORD + 76 + 11].copy_from_slice(b"203.0.113.8");
    assert_eq!(parse_utmp(&raw).unwrap(), vec![Ipv4Addr::new(203, 0, 113, 9), Ipv4Addr::new(203, 0, 113, 8)]);
    assert!(parse_utmp(&raw[..100]).is_err());
    // Merged: any part that cannot be read leaves its list unsupplied.
    let ok = local_never_list(Ok(full), Ok("nameserver 203.0.113.54\n"), Ok(route), Ok(&raw));
    assert_eq!(ok.gateways, Some(vec![Ipv4Addr::new(192, 168, 0, 1)]));
    assert_eq!(ok.owner_sessions.as_ref().map(Vec::len), Some(2));
    assert_eq!(ok.name_servers.as_ref().map(Vec::len), Some(2));
    assert!(address::check(Ipv4Addr::new(203, 0, 113, 9), &ok).is_err());
    let unread = Rejected::new("x");
    assert!(local_never_list(Err(unread), Ok(""), Ok(route), Ok(&raw)).owner_sessions.is_none());
    assert!(local_never_list(Ok(full), Err(unread), Ok(route), Ok(&raw)).name_servers.is_none());
    assert!(local_never_list(Ok(full), Ok(""), Err(unread), Ok(&raw)).gateways.is_none());
    assert!(local_never_list(Ok(full), Ok(""), Ok(route), Err(unread)).owner_sessions.is_none());
}

// ---- The real nft, in a private network namespace. ----

const CHILD: &str = "SG_HOSTBLOCK_NETNS_CHILD";

fn sh(program: &str, args: &[&str]) -> std::process::Output {
    std::process::Command::new(program).args(args).env_clear().output().unwrap()
}

/// Run as `cargo test -p spud-execd --lib hostblock_real_nft_in_a_private_network_namespace --
/// --ignored` (or the test binary directly with `--ignored --exact hostblock::tests::...`).
/// It re-runs itself under `unshare -Urn`; everything that changes the firewall happens in that
/// new, empty network namespace, which disappears with the process.
#[test]
#[ignore = "needs unshare -Urn and nft: hostblock_real_nft_in_a_private_network_namespace"]
fn hostblock_real_nft_in_a_private_network_namespace() {
    if std::env::var_os(CHILD).is_none() {
        let here = std::fs::read_link("/proc/self/ns/net").unwrap();
        let status = std::process::Command::new("/usr/bin/unshare")
            .args(["-Urn"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "hostblock::tests::hostblock_real_nft_in_a_private_network_namespace", "--ignored", "--nocapture", "--test-threads=1"])
            .env(CHILD, here)
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    // Safety: refuse unless this really is a different network namespace from the parent's.
    let parent = std::env::var_os(CHILD).unwrap();
    let here = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_ne!(here.as_os_str(), parent.as_os_str(), "not in a private network namespace");
    assert_eq!(nix::unistd::geteuid().as_raw(), 0);
    let nft = crate::paths::NFT;

    // Someone else's table and rules, which must be left exactly as they are.
    let other = "table inet someone_else {\n set friends { type ipv4_addr; elements = { 203.0.113.200 } }\n chain input { type filter hook input priority 0; policy accept; ip saddr @friends accept; }\n}\n";
    let mut child = std::process::Command::new(nft).args(["-f", "-"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), other.as_bytes()).unwrap();
    assert!(child.wait().unwrap().success());
    let before = sh(nft, &["-j", "list", "table", "inet", "someone_else"]).stdout;

    // A loopback path for a real packet: 203.0.113.7 is put on lo so a socket can use it as
    // its source; packets from it to 127.0.0.1 pass through the input hook.
    assert!(sh("/usr/bin/ip", &["link", "set", "lo", "up"]).status.success());
    assert!(sh("/usr/bin/ip", &["addr", "add", "203.0.113.7/32", "dev", "lo"]).status.success());
    let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(std::time::Duration::from_millis(300))).unwrap();
    let to = rx.local_addr().unwrap();
    let tx = std::net::UdpSocket::bind("203.0.113.7:0").unwrap();
    let mut buf = [0u8; 8];
    let mut delivered = |label: &str| {
        tx.send_to(label.as_bytes(), to).unwrap();
        rx.recv(&mut buf).is_ok()
    };
    assert!(delivered("open"), "loopback path must work before the block");

    // The real adapter, through the bounded real runner.
    let mut real = HostNftProcess;
    let mut e = Env::new();
    let (raw, env) = block("203.0.113.7", 900, MACHINE);
    let now = NOW;
    let r = e.apply(&raw, &env, &mut real, Switch::On, now).unwrap();
    assert_eq!(r.read_back.timeout, 900);
    assert!(r.read_back.expires <= 900 && r.read_back.expires >= 890);
    assert!(!delivered("blocked"), "the block must drop the packet");

    // The kernel refuses a second element by itself (size 1), whatever program asks.
    let second = sh(nft, &["add", "element", "inet", "spudguard_block", "block4", "{ 203.0.113.8 timeout 900s }"]);
    assert!(!second.status.success());
    // And the adapter refuses before trying.
    let (raw2, env2) = block("203.0.113.8", 900, MACHINE);
    assert_eq!(e.apply(&raw2, &env2, &mut real, Switch::On, now + 1).unwrap_err().code(), "block_already_active");

    // Removing is always allowed and needs no signature.
    assert_eq!(unblock(&mut real, Ipv4Addr::new(203, 0, 113, 7)).unwrap(), Unblocked::Removed);
    assert!(delivered("again"), "traffic flows after removal");
    assert_eq!(unblock(&mut real, Ipv4Addr::new(203, 0, 113, 7)).unwrap(), Unblocked::AlreadyGone);

    // The kernel timeout ends a block with no program running: add one with a two-second
    // timeout through the same fixed command, start nothing, wait, and it is gone.
    run(&mut real, &ARGV_APPLY, add_script(Ipv4Addr::new(203, 0, 113, 7), 2).into_bytes()).unwrap();
    assert_eq!(read_elements(&mut real).unwrap().len(), 1);
    assert!(!delivered("short"));
    std::thread::sleep(std::time::Duration::from_millis(3_500));
    assert!(read_elements(&mut real).unwrap().is_empty(), "the kernel removed the element by itself");
    assert!(delivered("expired"), "traffic flows after the kernel timeout");

    // A table of our name with another shape is refused and left alone.
    assert!(sh(nft, &["add", "rule", "inet", "spudguard_block", "input", "accept"]).status.success());
    let shaped = sh(nft, &["-j", "list", "table", "inet", "spudguard_block"]).stdout;
    let mut e2 = Env::new();
    let (raw3, env3) = block("203.0.113.9", 900, MACHINE);
    assert_eq!(e2.apply(&raw3, &env3, &mut real, Switch::On, now).unwrap_err().code(), "hostblock_table_unexpected");
    assert_eq!(sh(nft, &["-j", "list", "table", "inet", "spudguard_block"]).stdout, shaped);

    // Someone else's table is exactly as it was.
    assert_eq!(sh(nft, &["-j", "list", "table", "inet", "someone_else"]).stdout, before);
    eprintln!("hostblock namespace test: all checks passed");
}

// ---- The circuit breaker ----

#[test]
fn a_tripped_or_damaged_breaker_stops_a_block_before_the_firewall_changes() {
    use crate::breaker_gate::tests as breaker;
    use crate::circuit_breaker::BreakerLimits;
    type Close = fn(&Path);
    let doors: [(&str, Close); 2] =
        [("human_approval_required", breaker::trip), ("breaker_state_corrupt", breaker::damage)];
    for (code, close) in doors {
        let (_d, dir) = breaker::home();
        let _ = breaker::fresh(&dir);
        close(&dir);
        let mut gate = BreakerGate::open(&dir, BreakerLimits::default());
        let mut e = Env::new();
        let mut nft = FakeNft::default();
        let (raw, env) = block("203.0.113.7", 900, MACHINE);
        assert_eq!(e.guarded(&raw, &env, &mut nft, &mut gate).unwrap_err().code(), code);
        assert_eq!(nft.commands, ["list tables"], "no table was made");
        // The day's one block was not used up.
        let (raw, env) = block("203.0.113.7", 900, MACHINE);
        e.apply(&raw, &env, &mut nft, Switch::On, NOW).unwrap();
        // Removing it asks nobody.
        assert_eq!(unblock(&mut nft, outside()).unwrap(), Unblocked::Removed);
    }
}

#[test]
fn a_block_that_may_be_in_force_trips_the_breaker() {
    use crate::breaker_gate::tests as breaker;
    use crate::circuit_breaker::{BreakerState, ContainmentOutcome, TripReason};
    let (_d, dir) = breaker::home();
    let mut gate = breaker::fresh(&dir);
    let mut e = Env::new();
    let mut nft = FakeNft { add_error: Some("process_failed"), fail_deletes: true, ..FakeNft::default() };
    let (raw, env) = block("203.0.113.7", 900, MACHINE);
    let r = e.guarded(&raw, &env, &mut nft, &mut gate).unwrap_err();
    assert_eq!(r.code(), crate::blockapply::MAY_BE_IN_FORCE);
    let state = breaker::state(&dir);
    assert!(matches!(state, BreakerState::Tripped { reason: TripReason::RollbackUnconfirmed, .. }), "{state:?}");
    // And one that worked is only charged.
    let (_d, dir) = breaker::home();
    let mut gate = breaker::fresh(&dir);
    let (raw, env) = block("203.0.113.7", 900, MACHINE);
    Env::new().guarded(&raw, &env, &mut FakeNft::default(), &mut gate).unwrap();
    assert_eq!(breaker::written(&dir, ContainmentOutcome::Applied), 1);
}

/// A session that came in over an IPv6 socket is recorded as `::ffff:a.b.c.d`, in the address
/// field or as the host's text. The owner's own address could then be blocked.
#[test]
fn an_owner_session_over_an_ipv6_socket_is_never_blocked() {
    let full = "gateway none\nname_server none\ntime_source none\nnotification_route none\nmanagement none\napproved_machine none\nsite_network none\nowner_session none\n";
    let route = "Iface\tDestination\tGateway \tFlags\n";
    let mut raw = vec![0u8; UTMP_RECORD * 2];
    raw[0..2].copy_from_slice(&UTMP_USER_PROCESS.to_ne_bytes());
    raw[358..364].copy_from_slice(&[0xff, 0xff, 203, 0, 113, 9]);
    raw[UTMP_RECORD..UTMP_RECORD + 2].copy_from_slice(&UTMP_USER_PROCESS.to_ne_bytes());
    let host = b"::ffff:203.0.113.8";
    raw[UTMP_RECORD + 76..UTMP_RECORD + 76 + host.len()].copy_from_slice(host);
    let never = local_never_list(Ok(full), Ok(""), Ok(route), Ok(&raw));
    for last in [8, 9] {
        assert!(address::check(Ipv4Addr::new(203, 0, 113, last), &never).is_err(), "{last}");
    }
    address::check(outside(), &never).unwrap();
}
