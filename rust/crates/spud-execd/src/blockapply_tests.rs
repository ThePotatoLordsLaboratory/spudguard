//! Tests of the Stage A3 applier: a fake nft for every refusal path, a real spool in a private
//! temporary directory, and the real nft inside a private network namespace (`unshare -Urn`;
//! touches no real firewall).

use super::*;
use ed25519_dalek::SigningKey;
use spud_proto::types::{CaseId, ManifestId};
use spud_response::auto::ActionClass;
use spud_response::auto::standing::{StandingAction, StandingManifest};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;

const MACHINE: &str = "sensor-a.example.test";
const NOW: i64 = 1_800_000_000;
/// A public address used only as test data (not a documentation one: those are refused here).
const OUTSIDE: &str = "8.8.4.4";

fn outside() -> Ipv4Addr {
    Ipv4Addr::new(8, 8, 4, 4)
}

#[derive(Default)]
struct Nonces(BTreeSet<ManifestId>);
impl NonceLedger for Nonces {
    fn consume(&mut self, id: ManifestId, _: &Sha256Hex) -> Result<(), Rejected> {
        if self.0.insert(id) { Ok(()) } else { Err(Rejected::new("manifest_replayed")) }
    }
}

/// A fake nft that keeps our table's state and prints what nft 1.1.7 prints for it.
#[derive(Default)]
struct FakeNft {
    present: bool,
    elements: Vec<(Ipv4Addr, u64)>,
    dropped: u64,
    commands: Vec<String>,
    /// Print hostblock's shape (set `block4`, size 1) under our table name.
    hostblock_shape: bool,
    /// Report no element after an add (a failed read-back).
    lose_adds: bool,
    /// Fail this many element deletes (a passing nft failure).
    fail_deletes: u32,
}

impl FakeNft {
    fn table_json(&self) -> String {
        let elems: Vec<String> = self
            .elements
            .iter()
            .map(|(a, t)| {
                // nft omits an element's timeout when it equals the set's default.
                if *t == 900 {
                    format!(r#"{{"elem":{{"val":"{a}","expires":{}}}}}"#, t - 1)
                } else {
                    format!(r#"{{"elem":{{"val":"{a}","timeout":{t},"expires":{}}}}}"#, t - 1)
                }
            })
            .collect();
        let (count, elem) = if elems.is_empty() {
            (String::new(), String::new())
        } else {
            (format!(r#","count":{}"#, elems.len()), format!(r#","elem":[{}]"#, elems.join(",")))
        };
        let (set, size) = if self.hostblock_shape { ("block4", 1) } else { ("v4", 64) };
        format!(
            r#"{{"nftables":[{{"metainfo":{{"version":"1.1.7","release_name":"x","json_schema_version":1}}}},{{"table":{{"family":"inet","name":"spudguard_block","handle":1}}}},{{"chain":{{"family":"inet","table":"spudguard_block","name":"input","handle":2,"type":"filter","hook":"input","prio":-10,"policy":"accept"}}}},{{"set":{{"family":"inet","name":"{set}","table":"spudguard_block","type":"ipv4_addr","handle":1,"size":{size}{count},"flags":["timeout"],"timeout":900{elem}}}}},{{"rule":{{"family":"inet","table":"spudguard_block","chain":"input","handle":3,"expr":[{{"match":{{"op":"==","left":{{"payload":{{"protocol":"ip","field":"saddr"}}}},"right":"@{set}"}}}},{{"counter":{{"packets":{},"bytes":{}}}}},{{"drop":null}}]}}}}]}}"#,
            self.dropped,
            self.dropped * 60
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
            return Ok(format!(
                r#"{{"nftables":[{{"metainfo":{{"version":"1.1.7"}}}},{{"table":{{"family":"ip","name":"other","handle":9}}}}{t}]}}"#
            )
            .into_bytes());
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
        } else if let Some(rest) = text.strip_prefix("add element inet spudguard_block v4 { ") {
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
        } else if let Some(rest) = text.strip_prefix("delete element inet spudguard_block v4 { ") {
            if self.fail_deletes > 0 {
                self.fail_deletes -= 1;
                return Err(Rejected::new("process_failed"));
            }
            let a: Ipv4Addr = rest.trim_end_matches(" }\n").parse().unwrap();
            let before = self.elements.len();
            self.elements.retain(|(x, _)| *x != a);
            if self.elements.len() == before {
                return Err(Rejected::new("process_failed"));
            }
        } else {
            panic!("unexpected script {text:?}");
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

fn manifest(addr: &str, seconds: u32, machine: &str, signed_at: i64) -> StandingManifest {
    StandingManifest {
        schema: standing::SCHEMA.into(),
        manifest_id: ManifestId::new_v4(),
        class: ActionClass::BlockAddress.code().into(),
        request_id: "req-1".into(),
        case_id: CaseId::new_v4(),
        evidence_digest: Sha256Hex::zero(),
        record_digest: Sha256Hex::zero(),
        action: StandingAction::BlockAddress { machine: machine.into(), address: addr.into(), seconds },
        signed_at,
        not_after: signed_at + 90,
    }
}

fn block(addr: &str, seconds: u32) -> (Vec<u8>, SignatureEnvelope) {
    let m = manifest(addr, seconds, MACHINE, NOW);
    (m.canonical_bytes().unwrap(), m.sign(&key(), "auto-1").unwrap())
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn me() -> Custody {
    Custody::for_test(nix::unistd::geteuid().as_raw(), nix::unistd::getegid().as_raw())
}

struct Env {
    _state: tempfile::TempDir,
    caps: DayCaps,
    never: SiteAddresses,
    keys: StandingKeyring,
    nonces: Nonces,
    switch: Switch,
    time_trusted: bool,
}

impl Env {
    fn new() -> Self {
        let state = private_dir();
        let caps = DayCaps::open(state.path(), &me()).unwrap();
        Env {
            _state: state,
            caps,
            never: SiteAddresses::empty_supplied(),
            keys: ring(),
            nonces: Nonces::default(),
            switch: Switch::On,
            time_trusted: true,
        }
    }
    fn ctx(&mut self, now: i64) -> Context<'_> {
        Context {
            machine: MACHINE,
            switch: self.switch,
            keys: &self.keys,
            time_trusted: self.time_trusted,
            never: &self.never,
            state: Ok(BlockState { started: now, clock: Box::new(move || Ok(now)), nonces: &mut self.nonces, caps: &self.caps }),
        }
    }
    fn apply(&mut self, raw: &[u8], env: &SignatureEnvelope, nft: &mut dyn CommandBackend, now: i64) -> Result<BlockReceipt, BlockRefused> {
        let mut ctx = self.ctx(now);
        admit_and_block(raw, env, &mut ctx, nft)
    }
}

// ---- The table and its commands ----

#[test]
fn a_block_creates_only_its_own_table_and_carries_the_kernel_timeout() {
    let mut e = Env::new();
    let mut nft = FakeNft::default();
    let (raw, env) = block(OUTSIDE, 900);
    let r = e.apply(&raw, &env, &mut nft, NOW).unwrap();
    assert_eq!((r.address, r.seconds, r.ends_at), (outside(), 900, NOW + 900));
    assert_eq!(r.read_back, Element { address: outside(), timeout: 900, expires: 899 });
    assert_eq!(nft.commands.iter().filter(|c| c.starts_with("create table")).count(), 1);
    assert!(nft.commands.contains(&"add element inet spudguard_block v4 { 8.8.4.4 timeout 900s }\n".to_string()));
    // Every script that changed anything names our table and nothing else.
    for c in nft.commands.iter().filter(|c| !c.starts_with("list")) {
        for line in c.lines() {
            assert!(line.contains(" inet spudguard_block"), "{line}");
            assert!(!line.starts_with("flush") && !line.starts_with("delete table"), "{line}");
        }
    }
}

#[test]
fn the_create_script_is_exactly_the_planned_table() {
    let s = create_script();
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(
        lines,
        [
            "create table inet spudguard_block",
            "add set inet spudguard_block v4 { type ipv4_addr; flags timeout; timeout 900s; size 64; }",
            "add chain inet spudguard_block input { type filter hook input priority -10; policy accept; }",
            "add rule inet spudguard_block input ip saddr @v4 counter drop",
        ]
    );
}

#[test]
fn only_the_fixed_commands_can_run() {
    let spec = |argv: &[&str], stdin: &str| CommandSpec {
        program: Program::Nft,
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        stdin: stdin.as_bytes().to_vec(),
        timeout_ms: 5_000,
        max_output: MAX_NFT_OUTPUT,
    };
    let ok = |argv: &[&str], stdin: &str| validate_spec(&spec(argv, stdin)).is_ok();
    assert!(ok(&ARGV_APPLY, &create_script()));
    assert!(ok(&ARGV_APPLY, &add_script(outside(), 900)));
    assert!(ok(&ARGV_APPLY, &delete_script(outside())));
    assert!(ok(&ARGV_TABLES, ""));
    assert!(ok(&ARGV_TABLE, ""));
    for bad in [
        "flush ruleset\n",
        "flush table inet spudguard_block\n",
        "delete table inet spudguard_block\n",
        "add element inet spudguard_block v4 { 8.8.4.4 timeout 901s }\n",
        "add element inet spudguard_block v4 { 8.8.4.4 }\n",
        "add element inet spudguard_block v4 { 8.8.4.4 timeout 900s }\nflush ruleset\n",
        "add element inet spudguard_block v4 { 8.8.4.0/24 timeout 900s }\n",
        "add element inet spudguard_block v4 { 8.8.4.4, 8.8.8.8 timeout 900s }\n",
        "add element inet filter v4 { 8.8.4.4 timeout 900s }\n",
        "add element inet spudguard_block block4 { 8.8.4.4 timeout 900s }\n",
        "add rule inet spudguard_block input accept\n",
        "delete element inet spudguard_block v4 { 8.8.4.4 }\nadd rule inet spudguard_block input accept\n",
        "",
    ] {
        assert!(!ok(&ARGV_APPLY, bad), "{bad:?}");
    }
    assert!(!ok(&["list", "ruleset"], ""));
    assert!(!ok(&["-j", "list", "ruleset"], ""));
    assert!(!ok(&["-j", "list", "table", "inet", "filter"], ""));
    assert!(!ok(&ARGV_TABLES, "x"));
    let mut other = spec(&ARGV_TABLES, "");
    other.program = Program::SshKeygen;
    assert!(validate_spec(&other).is_err());
}

#[test]
fn a_table_of_another_shape_is_refused_and_left_alone() {
    let mut e = Env::new();
    let mut nft = FakeNft { present: true, hostblock_shape: true, ..FakeNft::default() };
    let (raw, env) = block(OUTSIDE, 900);
    assert_eq!(e.apply(&raw, &env, &mut nft, NOW).unwrap_err().code, "block_table_unexpected");
    assert!(nft.commands.iter().all(|c| c.starts_with("list")), "{:?}", nft.commands);
    assert_eq!(unblock(&mut nft, outside()).unwrap_err().code(), "block_table_unexpected");
    assert!(nft.commands.iter().all(|c| c.starts_with("list")));
}

#[test]
fn parses_the_real_nft_output() {
    // Captured from nft 1.1.7 in a private namespace: one element at the set's default
    // timeout (nft omits it), one with its own.
    let raw = br#"{"nftables": [{"metainfo": {"version": "1.1.7", "release_name": "Commodore Bullmoose #8", "json_schema_version": 1}}, {"table": {"family": "inet", "name": "spudguard_block", "handle": 1}}, {"chain": {"family": "inet", "table": "spudguard_block", "name": "input", "handle": 2, "type": "filter", "hook": "input", "prio": -10, "policy": "accept"}}, {"set": {"family": "inet", "name": "v4", "table": "spudguard_block", "type": "ipv4_addr", "handle": 1, "size": 64, "count": 2, "flags": ["timeout"], "timeout": 900, "elem": [{"elem": {"val": "8.8.4.4", "expires": 899}}, {"elem": {"val": "9.9.9.10", "timeout": 120, "expires": 119}}]}}, {"rule": {"family": "inet", "table": "spudguard_block", "chain": "input", "handle": 3, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@v4"}}, {"counter": {"packets": 7, "bytes": 420}}, {"drop": null}]}}]}"#;
    let t = parse_table(raw).unwrap();
    assert_eq!(t.dropped_packets, 7);
    assert_eq!(
        t.elements,
        [
            Element { address: outside(), timeout: 900, expires: 899 },
            Element { address: Ipv4Addr::new(9, 9, 9, 10), timeout: 120, expires: 119 }
        ]
    );
    // The same with no elements (nft prints neither count nor elem).
    let empty = br#"{"nftables": [{"metainfo": {"version": "1.1.7", "release_name": "Commodore Bullmoose #8", "json_schema_version": 1}}, {"table": {"family": "inet", "name": "spudguard_block", "handle": 1}}, {"chain": {"family": "inet", "table": "spudguard_block", "name": "input", "handle": 2, "type": "filter", "hook": "input", "prio": -10, "policy": "accept"}}, {"set": {"family": "inet", "name": "v4", "table": "spudguard_block", "type": "ipv4_addr", "handle": 1, "size": 64, "flags": ["timeout"], "timeout": 900}}, {"rule": {"family": "inet", "table": "spudguard_block", "chain": "input", "handle": 3, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@v4"}}, {"counter": {"packets": 0, "bytes": 0}}, {"drop": null}]}}]}"#;
    assert!(parse_table(empty).unwrap().elements.is_empty());
    // A rule without the counter, an accept rule, another set size or default: refused.
    for (from, to) in [
        (r#"{"counter": {"packets": 0, "bytes": 0}}, "#, ""),
        (r#"{"drop": null}"#, r#"{"accept": null}"#),
        (r#""size": 64"#, r#""size": 65"#),
        (r#""timeout": 900}"#, r#""timeout": 3600}"#),
        (r#""prio": -10"#, r#""prio": 0"#),
    ] {
        let text = std::str::from_utf8(empty).unwrap().replacen(from, to, 1);
        assert_ne!(text.as_bytes(), empty.as_slice(), "{from}");
        assert_eq!(parse_table(text.as_bytes()).unwrap_err().code(), "block_table_unexpected", "{from}");
    }
}

#[test]
fn a_failed_read_back_takes_the_element_out_again() {
    let mut e = Env::new();
    let mut nft = FakeNft { lose_adds: true, ..FakeNft::default() };
    let (raw, env) = block(OUTSIDE, 900);
    assert_eq!(e.apply(&raw, &env, &mut nft, NOW).unwrap_err().code, "block_readback_failed");
    assert!(nft.elements.is_empty());
}

// ---- Refused addresses ----

#[test]
fn compiled_ranges_are_refused() {
    // Private addresses are built from octets so the public tree carries no private literal.
    let private = [
        Ipv4Addr::new(10, 1, 2, 3),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(172, 31, 255, 254),
        Ipv4Addr::new(192, 168, 1, 10),
    ];
    for addr in private {
        assert_eq!(compiled_refusal(addr), Some("address_private"), "{addr}");
    }
    for a in [
        "10.0.0.0",
        "172.16.0.0",
        "192.168.0.0",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "100.100.100.100",
        "100.127.255.254",
        "224.0.0.251",
        "239.255.255.250",
        "192.0.2.10",
        "198.51.100.10",
        "203.0.113.7",
        "0.0.0.0",
        "255.255.255.255",
        "240.0.0.1",
        "198.18.0.1",
    ] {
        let addr = address::parse_strict(a).unwrap();
        assert!(compiled_refusal(addr).is_some(), "{a}");
        assert!(refuse_address(addr, &SiteAddresses::empty_supplied()).is_err(), "{a}");
    }
    assert_eq!(compiled_refusal("100.101.102.103".parse().unwrap()), Some("address_shared_space"));
    assert_eq!(compiled_refusal("203.0.113.1".parse().unwrap()), Some("address_documentation_or_special"));
    for a in ["8.8.4.4", "1.1.1.2", "100.63.255.255", "100.128.0.0", "203.0.114.1"] {
        assert_eq!(compiled_refusal(a.parse().unwrap()), None, "{a}");
    }
}

#[test]
fn refused_addresses_never_reach_the_firewall_and_carry_their_reason() {
    for (a, code) in [
        ("10.0.0.0", "address_private"),
        ("100.100.1.1", "address_shared_space"),
        ("127.0.0.2", "address_loopback"),
        ("192.0.2.1", "address_documentation_or_special"),
        ("198.51.100.200", "address_documentation_or_special"),
    ] {
        let mut e = Env::new();
        let mut nft = FakeNft::default();
        let (raw, env) = block(a, 900);
        let r = e.apply(&raw, &env, &mut nft, NOW).unwrap_err();
        assert_eq!((r.code, r.address), (code, Some(a.parse().unwrap())), "{a}");
        assert!(nft.commands.is_empty(), "{a}: {:?}", nft.commands);
        assert_eq!(e.caps.count(NOW / 86_400), (0, 0), "{a}");
    }
}

const NEVER_FILE: &str = "gateway 9.9.9.1\nname_server 9.9.9.9\ntime_source none\nnotification_route none\nmanagement 45.1.2.0/24\napproved_machine none\nsite_network none\nowner_session none\n";
const ROUTE: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
fn facts<'a>(utmp: Result<&'a [u8], Rejected>, logind: Result<Vec<Ipv4Addr>, Rejected>) -> LocalFacts<'a> {
    LocalFacts {
        never_file: Ok(NEVER_FILE),
        resolv_conf: Ok("nameserver 149.112.112.112\n"),
        proc_route: Ok(ROUTE),
        utmp,
        logind,
    }
}

/// One login record: type `kind`, `addr_v6` in `ut_addr_v6`, `host` in `ut_host`.
fn utmp_record(kind: i16, addr_v6: [u8; 16], host: &str) -> Vec<u8> {
    let mut r = vec![0u8; hostblock::UTMP_RECORD];
    r[0..2].copy_from_slice(&kind.to_ne_bytes());
    r[76..76 + host.len()].copy_from_slice(host.as_bytes());
    r[348..364].copy_from_slice(&addr_v6);
    r
}

fn v4_field(a: [u8; 4]) -> [u8; 16] {
    let mut f = [0u8; 16];
    f[..4].copy_from_slice(&a);
    f
}

fn mapped_field(a: [u8; 4]) -> [u8; 16] {
    std::net::Ipv4Addr::from(a).to_ipv6_mapped().octets()
}

#[test]
fn authenticated_login_records_protect_ipv4_and_ipv4_mapped_peers() {
    let mut raw = Vec::new();
    raw.extend(utmp_record(7, v4_field([8, 8, 8, 8]), "8.8.8.8"));
    raw.extend(utmp_record(7, mapped_field([9, 9, 9, 10]), ""));
    raw.extend(utmp_record(7, [0; 16], "::ffff:9.9.9.11"));
    raw.extend(utmp_record(7, [0; 16], "9.9.9.12"));
    // A finished login (DEAD_PROCESS) protects nobody.
    raw.extend(utmp_record(8, mapped_field([9, 9, 9, 13]), "::ffff:9.9.9.13"));
    assert_eq!(parse_utmp_mapped(&raw).unwrap(), [Ipv4Addr::new(9, 9, 9, 10), Ipv4Addr::new(9, 9, 9, 11)]);
    let never = never_list(facts(Ok(&raw), Ok(Vec::new())));
    for a in ["8.8.8.8", "9.9.9.10", "9.9.9.11", "9.9.9.12"] {
        assert_eq!(refuse_address(a.parse().unwrap(), &never).unwrap_err().code(), "address_is_owner_session", "{a}");
    }
    assert!(refuse_address("9.9.9.13".parse().unwrap(), &never).is_ok());
    // A torn or oversized file refuses every address.
    let torn = &raw[..raw.len() - 1];
    assert_eq!(parse_utmp_mapped(torn).unwrap_err().code(), "login_records_unreadable");
    assert_eq!(
        refuse_address(outside(), &never_list(facts(Ok(torn), Ok(Vec::new())))).unwrap_err().code(),
        "address_list_not_supplied"
    );
    let huge = vec![0u8; MAX_UTMP_BYTES + hostblock::UTMP_RECORD];
    assert_eq!(parse_utmp_mapped(&huge).unwrap_err().code(), "login_records_unreadable");
}

/// What logind 255 writes for an `ssh -N` (or `ssh host cmd`) session: no terminal at all.
const SSH_N_SESSION: &str = "# This is private data. Do not parse.\nUID=1000\nUSER=owner\nACTIVE=1\nIS_DISPLAY=0\nSTATE=active\nREMOTE=1\nTYPE=unspecified\nORIGINAL_TYPE=unspecified\nCLASS=user\nSCOPE=session-7.scope\nFIFO=/run/systemd/sessions/7.ref\nREMOTE_HOST=8.8.8.8\nSERVICE=sshd\nLEADER=1234\nREALTIME=1800000000000000\nMONOTONIC=1000\n";

#[test]
fn logind_session_files_name_remote_peers_only() {
    let some = |a: [u8; 4]| Some(Ipv4Addr::from(a));
    for (text, want) in [
        (SSH_N_SESSION, some([8, 8, 8, 8])),
        ("REMOTE=yes\nREMOTE_HOST=::ffff:9.9.9.10\n", some([9, 9, 9, 10])),
        ("REMOTE=1\nREMOTE_HOST=::FFFF:9.9.9.11%eth0\n", some([9, 9, 9, 11])),
        ("REMOTE_HOST=8.8.8.8\n", some([8, 8, 8, 8])),
        ("REMOTE=0\nREMOTE_HOST=8.8.8.8\n", None),
        ("REMOTE=no\nREMOTE_HOST=8.8.8.8\n", None),
        ("# This is private data. Do not parse.\nUID=1000\nREMOTE=0\nTYPE=tty\nTTY=tty1\n", None),
        ("REMOTE=1\nREMOTE_HOST=2001:db8::1\n", None),
    ] {
        assert_eq!(parse_logind_session(text).unwrap(), want, "{text:?}");
    }
    for bad in [
        "REMOTE=1\n",
        "REMOTE=1\nREMOTE_HOST=\n",
        "REMOTE=1\nREMOTE_HOST=owner-laptop.example.test\n",
        "REMOTE=maybe\nREMOTE_HOST=8.8.8.8\n",
        "REMOTE=1\nREMOTE=0\nREMOTE_HOST=8.8.8.8\n",
        "REMOTE=1\nREMOTE_HOST=8.8.8.8\nREMOTE_HOST=1.1.1.2\n",
        "garbage\n",
    ] {
        assert_eq!(parse_logind_session(bad).unwrap_err().code(), "login_sessions_unreadable", "{bad:?}");
    }
}

fn sessions_dir() -> (tempfile::TempDir, PathBuf) {
    let base = private_dir();
    let dir = base.path().join("sessions");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    (base, dir)
}

#[test]
fn logind_sessions_are_read_with_custody_and_protect_non_terminal_ssh() {
    let me_uid = nix::unistd::geteuid().as_raw();
    let (_base, dir) = sessions_dir();
    put(&dir, "7", SSH_N_SESSION, 0o644);
    put(&dir, "8", "REMOTE=0\nTYPE=tty\n", 0o644);
    put(&dir, "c9", "REMOTE=1\nREMOTE_HOST=::ffff:9.9.9.10\n", 0o644);
    nix::unistd::mkfifo(&dir.join("7.ref"), nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    put(&dir, ".#7aBcDe", "half written", 0o600);
    std::fs::create_dir(dir.join("sub")).unwrap();
    let mut peers = read_logind_sessions(&dir, me_uid).unwrap();
    peers.sort();
    assert_eq!(peers, [Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(9, 9, 9, 10)]);
    let never = never_list(facts(Ok(&[]), Ok(peers)));
    for a in ["8.8.8.8", "9.9.9.10"] {
        assert_eq!(refuse_address(a.parse().unwrap(), &never).unwrap_err().code(), "address_is_owner_session", "{a}");
    }
    let mut e = Env::new();
    e.never = never;
    let mut nft = FakeNft::default();
    let (raw, env) = block("8.8.8.8", 900);
    assert_eq!(e.apply(&raw, &env, &mut nft, NOW).unwrap_err().code, "address_is_owner_session");
    assert!(nft.commands.is_empty());
}

#[test]
fn an_unreadable_session_directory_refuses_every_address() {
    let me_uid = nix::unistd::geteuid().as_raw();
    let refused = |r: Result<Vec<Ipv4Addr>, Rejected>| {
        let code = r.as_ref().map(|_| "ok").unwrap_or_else(Rejected::code);
        assert_eq!(code, "login_sessions_unreadable");
        let never = never_list(facts(Ok(&[]), r));
        assert_eq!(refuse_address(outside(), &never).unwrap_err().code(), "address_list_not_supplied");
    };
    // Missing.
    let (_b0, missing) = sessions_dir();
    std::fs::remove_dir(&missing).unwrap();
    refused(read_logind_sessions(&missing, me_uid));
    // Group- or world-writable, owned by someone else, or a symlink.
    let (_b1, dir) = sessions_dir();
    for mode in [0o775, 0o757] {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        refused(read_logind_sessions(&dir, me_uid));
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    refused(read_logind_sessions(&dir, me_uid.wrapping_add(1)));
    let link = dir.with_file_name("link");
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    refused(read_logind_sessions(&link, me_uid));
    // A session file that is writable by others, too large, or names its peer by host name.
    for (body, mode) in [
        (SSH_N_SESSION.to_owned(), 0o664),
        (SSH_N_SESSION.to_owned(), 0o646),
        (format!("{SSH_N_SESSION}{}", "X=y\n".repeat(MAX_SESSION_BYTES / 4)), 0o644),
        ("REMOTE=1\nREMOTE_HOST=owner-laptop.example.test\n".to_owned(), 0o644),
    ] {
        let (_b, d) = sessions_dir();
        put(&d, "3", &body, mode);
        refused(read_logind_sessions(&d, me_uid));
    }
    // Unreadable (skipped as root, who reads it anyway).
    if me_uid != 0 {
        let (_b, d) = sessions_dir();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o000)).unwrap();
        refused(read_logind_sessions(&d, me_uid));
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // An empty but sound directory protects nobody and refuses nothing.
    let (_b2, empty) = sessions_dir();
    assert!(refuse_address(outside(), &never_list(facts(Ok(&[]), read_logind_sessions(&empty, me_uid)))).is_ok());
}

#[test]
fn an_unauthenticated_connection_to_the_ssh_port_is_not_a_session() {
    // A peer that only holds a TCP connection to port 22 (pre-authentication) has no login
    // record and no logind session, so nothing protects it and it can be blocked.
    let never = never_list(facts(Ok(&[]), Ok(Vec::new())));
    let preauth: Ipv4Addr = "8.8.8.8".parse().unwrap();
    assert!(refuse_address(preauth, &never).is_ok());
    let mut e = Env::new();
    e.never = never;
    let mut nft = FakeNft::default();
    let (raw, env) = block("8.8.8.8", 900);
    assert_eq!(e.apply(&raw, &env, &mut nft, NOW).unwrap().address, preauth);
    // And the applier never reads the kernel's socket tables.
    let src = include_str!("blockapply.rs");
    assert!(!src.contains(concat!("/proc/net/", "tcp")), "socket tables must not be read");
}

#[test]
fn site_protected_addresses_are_refused() {
    let never = never_list(facts(Ok(&[]), Ok(Vec::new())));
    for (a, code) in [
        ("9.9.9.1", "address_is_gateway"),
        ("9.9.9.9", "address_is_name_server"),
        ("149.112.112.112", "address_is_name_server"),
        ("45.1.2.77", "address_is_management"),
    ] {
        assert_eq!(refuse_address(a.parse().unwrap(), &never).unwrap_err().code(), code, "{a}");
        let mut e = Env::new();
        e.never = never.clone();
        let mut nft = FakeNft::default();
        let (raw, env) = block(a, 900);
        assert_eq!(e.apply(&raw, &env, &mut nft, NOW).unwrap_err().code, code, "{a}");
        assert!(nft.commands.is_empty());
    }
    // The routing table's gateway is private and already refused by the compiled ranges.
    assert!(refuse_address(outside(), &never).is_ok());
    let no_never = never_list(LocalFacts { never_file: Err(Rejected::new("x")), ..facts(Ok(&[]), Ok(Vec::new())) });
    assert_eq!(refuse_address(outside(), &no_never).unwrap_err().code(), "address_list_not_supplied");
}

// ---- Time trust (systemd-timesyncd's marker) ----

/// `run/systemd/timesync/synchronized`, all owned by this test's user, the marker touched
/// `age` seconds before NOW.
fn marker_tree(age: i64) -> (tempfile::TempDir, PathBuf) {
    let base = private_dir();
    let run = base.path().join("run");
    let ts = run.join("systemd").join("timesync");
    std::fs::create_dir_all(&ts).unwrap();
    for d in [run.clone(), run.join("systemd"), ts.clone()] {
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let m = put(&ts, "synchronized", "", 0o644);
    touch(&m, NOW - age);
    (base, run)
}

fn touch(path: &Path, at: i64) {
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::try_from(at).unwrap());
    std::fs::File::options().write(true).open(path).unwrap().set_modified(t).unwrap();
}

#[test]
fn the_time_marker_is_trusted_when_owned_by_the_timesync_account() {
    let me_uid = nix::unistd::geteuid().as_raw();
    let (_b, run) = marker_tree(60);
    let ts = run.join("systemd").join("timesync");
    // The real timesyncd layout: the marker directory and the marker belong to the (non-root)
    // timesync account, resolved from the account files.
    if me_uid != 0 {
        let real = MarkerOwners { root: 0, timesync: Some(me_uid) };
        assert!(timesync_marker_trusted(&ts, real, NOW).is_ok());
        // Not resolved: only root may own it, so a non-root owner is refused.
        assert!(timesync_marker_trusted(&ts, MarkerOwners { root: 0, timesync: None }, NOW).is_err());
        // Another non-root account is refused.
        let other = MarkerOwners { root: 0, timesync: Some(me_uid.wrapping_add(1)) };
        assert!(timesync_marker_trusted(&ts, other, NOW).is_err());
    }
    // The whole chain, with this test's user standing in for root.
    let owners = MarkerOwners { root: me_uid, timesync: None };
    assert!(time_marker_trusted(&run, owners, NOW).is_ok());
    // `/run` and `/run/systemd` must belong to root, never to the timesync account.
    let stand_in = MarkerOwners { root: me_uid.wrapping_add(1), timesync: Some(me_uid) };
    assert_eq!(time_marker_trusted(&run, stand_in, NOW).unwrap_err().code(), "time_untrusted");
    // Production names the real places.
    assert_eq!(Path::new(RUN_DIR).join("systemd/timesync/synchronized"), Path::new(TIME_SYNC_MARKER));
    assert_eq!(TIMESYNC_USER, "systemd-timesync");
}

#[test]
fn a_stale_missing_linked_or_writable_time_marker_is_refused() {
    let me_uid = nix::unistd::geteuid().as_raw();
    let owners = MarkerOwners { root: me_uid, timesync: None };
    let check = |run: &Path| time_marker_trusted(run, owners, NOW);
    // Freshness: within a day, at most five minutes ahead.
    for (age, ok) in [(0, true), (TIME_SYNC_MAX_AGE_SECONDS, true), (TIME_SYNC_MAX_AGE_SECONDS + 1, false), (-300, true), (-301, false)] {
        let (_b, run) = marker_tree(age);
        assert_eq!(check(&run).is_ok(), ok, "age {age}");
    }
    let ts = |run: &Path| run.join("systemd").join("timesync");
    // Missing.
    let (_b, run) = marker_tree(60);
    std::fs::remove_file(ts(&run).join("synchronized")).unwrap();
    assert!(check(&run).is_err());
    // A symlink to a good marker.
    let (_b, run) = marker_tree(60);
    let real = ts(&run).join("real");
    std::fs::rename(ts(&run).join("synchronized"), &real).unwrap();
    std::os::unix::fs::symlink(&real, ts(&run).join("synchronized")).unwrap();
    assert!(check(&run).is_err());
    // Two links.
    let (_b, run) = marker_tree(60);
    std::fs::hard_link(ts(&run).join("synchronized"), ts(&run).join("second")).unwrap();
    assert!(check(&run).is_err());
    // A directory in its place.
    let (_b, run) = marker_tree(60);
    std::fs::remove_file(ts(&run).join("synchronized")).unwrap();
    std::fs::create_dir(ts(&run).join("synchronized")).unwrap();
    assert!(check(&run).is_err());
    // Group- or world-writable marker, marker directory, `systemd` or `run`.
    for (which, mode) in [("marker", 0o664), ("marker", 0o646), ("timesync", 0o775), ("timesync", 0o757), ("systemd", 0o777), ("run", 0o775)] {
        let (_b, run) = marker_tree(60);
        let p = match which {
            "marker" => ts(&run).join("synchronized"),
            "timesync" => ts(&run),
            "systemd" => run.join("systemd"),
            _ => run.clone(),
        };
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(check(&run).is_err(), "{which} {mode:o}");
    }
    // A symlinked marker directory or `systemd` directory.
    let (_b, run) = marker_tree(60);
    let moved = run.join("elsewhere");
    std::fs::rename(ts(&run), &moved).unwrap();
    std::os::unix::fs::symlink(&moved, ts(&run)).unwrap();
    assert!(check(&run).is_err());
    let (_b, run) = marker_tree(60);
    let moved = run.with_file_name("sys2");
    std::fs::rename(run.join("systemd"), &moved).unwrap();
    std::os::unix::fs::symlink(&moved, run.join("systemd")).unwrap();
    assert!(check(&run).is_err());
}

// ---- Signature, replay and expiry ----

#[test]
fn signature_replay_and_expiry_are_checked() {
    let mut e = Env::new();
    let mut nft = FakeNft::default();
    let (raw, env) = block(OUTSIDE, 900);

    // A changed byte of the manifest: the signature no longer matches.
    let mut changed = String::from_utf8(raw.clone()).unwrap().replace("8.8.4.4", "8.8.4.5").into_bytes();
    assert_eq!(e.apply(&changed, &env, &mut nft, NOW).unwrap_err().code, "signature_invalid");
    changed.clear();
    // Signed by a key that is not pinned.
    let m = manifest(OUTSIDE, 900, MACHINE, NOW);
    let other = m.sign(&SigningKey::from_bytes(&[7u8; 32]), "auto-1").unwrap();
    assert_eq!(e.apply(&m.canonical_bytes().unwrap(), &other, &mut nft, NOW).unwrap_err().code, "signature_invalid");
    let unknown = m.sign(&key(), "auto-9").unwrap();
    assert_eq!(e.apply(&m.canonical_bytes().unwrap(), &unknown, &mut nft, NOW).unwrap_err().code, "unknown_key");
    // Expired, and stamped too far ahead.
    assert_eq!(e.apply(&raw, &env, &mut nft, NOW + 90).unwrap_err().code, "standing_expired_or_early");
    let early = manifest(OUTSIDE, 900, MACHINE, NOW + 31);
    let early_env = early.sign(&key(), "auto-1").unwrap();
    assert_eq!(
        e.apply(&early.canonical_bytes().unwrap(), &early_env, &mut nft, NOW).unwrap_err().code,
        "standing_expired_or_early"
    );
    assert!(nft.commands.is_empty());

    // Accepted once, then a replay of the same bytes is refused.
    e.apply(&raw, &env, &mut nft, NOW + 1).unwrap();
    unblock(&mut nft, outside()).unwrap();
    assert_eq!(e.apply(&raw, &env, &mut nft, NOW + 2).unwrap_err().code, "manifest_replayed");
}

#[test]
fn switch_time_machine_and_length_are_checked() {
    let (raw, env) = block(OUTSIDE, 900);
    let mut e = Env::new();
    e.switch = Switch::Off;
    assert_eq!(e.apply(&raw, &env, &mut FakeNft::default(), NOW).unwrap_err().code, "automation_switched_off");
    let mut e = Env::new();
    e.time_trusted = false;
    assert_eq!(e.apply(&raw, &env, &mut FakeNft::default(), NOW).unwrap_err().code, "time_untrusted");
    let mut e = Env::new();
    let m = manifest(OUTSIDE, 900, "another-machine", NOW);
    let s = m.sign(&key(), "auto-1").unwrap();
    assert_eq!(e.apply(&m.canonical_bytes().unwrap(), &s, &mut FakeNft::default(), NOW).unwrap_err().code, "standing_wrong_machine");
    for secs in [59, 901, 3600] {
        let mut e = Env::new();
        let (raw, env) = block(OUTSIDE, secs);
        assert_eq!(e.apply(&raw, &env, &mut FakeNft::default(), NOW).unwrap_err().code, "standing_seconds_out_of_range");
    }
}

// ---- Caps ----

#[test]
fn one_block_at_a_time_and_one_a_day() {
    let mut e = Env::new();
    let mut nft = FakeNft::default();
    let (raw, env) = block(OUTSIDE, 900);
    e.apply(&raw, &env, &mut nft, NOW).unwrap();
    // A second while the first is in force.
    let (raw2, env2) = block("1.1.1.2", 900);
    assert_eq!(e.apply(&raw2, &env2, &mut nft, NOW).unwrap_err().code, "block_already_active");
    // After the first ends, still refused the same UTC day; the slot is never given back.
    nft.elements.clear();
    let (raw3, env3) = block("1.1.1.2", 900);
    assert_eq!(e.apply(&raw3, &env3, &mut nft, NOW + 60).unwrap_err().code, "block_daily_limit");
    // The next UTC day it is allowed again.
    let tomorrow = (NOW.div_euclid(86_400) + 1) * 86_400 + 5;
    let m = manifest("1.1.1.2", 600, MACHINE, tomorrow);
    let s = m.sign(&key(), "auto-1").unwrap();
    let r = e.apply(&m.canonical_bytes().unwrap(), &s, &mut nft, tomorrow).unwrap();
    assert_eq!(r.read_back.timeout, 600);
}

#[test]
fn day_caps_are_durable_and_hold_a_local_ceiling() {
    let dir = private_dir();
    let caps = DayCaps::open(dir.path(), &me()).unwrap();
    let d = Sha256Hex::zero();
    caps.take(100, &d).unwrap();
    assert_eq!(caps.count(100), (1, 1));
    // Durable: a fresh handle on the same directory sees the slot.
    let again = DayCaps::open(dir.path(), &me()).unwrap();
    assert_eq!(again.take(100, &d).unwrap_err().code(), "block_daily_limit");
    // The local ceiling: with every ceiling slot taken, a fresh day's host slot is still
    // charged and the block refused.
    for n in 1..=LAB_PER_DAY {
        std::fs::write(dir.path().join(format!("101.lab{n}")), b"x").unwrap();
    }
    assert_eq!(again.take(101, &d).unwrap_err().code(), "block_lab_daily_limit");
    assert_eq!(again.count(101), (1, 2));
    // Old days are pruned; the newest charged day is kept whatever the clock says.
    assert_eq!(again.prune(104).unwrap(), 2);
    assert_eq!(again.count(100), (0, 0));
    assert_eq!(again.count(101), (1, 2));
    // The directory itself must be private and owned by the custodian.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(DayCaps::open(dir.path(), &me()).err().unwrap().code(), "day_caps_directory");
}

// ---- The spool ----

fn put(dir: &Path, name: &str, body: &str, mode: u32) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

#[test]
fn request_lines_parse_strictly() {
    let (raw, env) = block(OUTSIDE, 900);
    let line = block_line(&raw, &env);
    assert_eq!(parse_request(line.as_bytes()).unwrap(), Request::Block { manifest: raw.clone(), envelope: env.clone() });
    assert_eq!(parse_request(unblock_line(outside()).as_bytes()).unwrap(), Request::Unblock { address: outside() });
    let long = format!("{REQUEST_SCHEMA} unblock {}\n", "1".repeat(MAX_REQUEST_BYTES));
    for bad in [
        "",
        "\n",
        unblock_line(outside()).trim_end(),
        &format!("{}{}", unblock_line(outside()), unblock_line(outside())),
        &format!("{REQUEST_SCHEMA} unblock 8.8.4.4 \n"),
        &format!("{REQUEST_SCHEMA} unblock 8.8.4.4/32\n"),
        &format!("{REQUEST_SCHEMA} unblock 008.8.4.4\n"),
        &format!("{REQUEST_SCHEMA}  unblock 8.8.4.4\n"),
        &format!("{REQUEST_SCHEMA} unblock 8.8.4.4\r\n"),
        "spudguard.block-request.v2 unblock 8.8.4.4\n",
        &format!("{REQUEST_SCHEMA} flush\n"),
        &format!("{REQUEST_SCHEMA} block auto-1 sig\n"),
        &format!("{REQUEST_SCHEMA} block auto-1 sig !!notbase64\n"),
        &line.replace(' ', "\t"),
        &long,
    ] {
        assert!(parse_request(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

#[test]
fn request_names_are_narrow() {
    for ok in ["a.req", "case-1_2.req", "x.y.req"] {
        assert!(request_name(ok), "{ok}");
    }
    for bad in [".req", ".a.req", "a.req.tmp", ".a.tmp", "a.REQ", "a b.req", "../a.req", "a/b.req", &format!("{}.req", "a".repeat(65))] {
        assert!(!request_name(bad), "{bad}");
    }
}

#[test]
fn the_spool_directory_must_be_private_and_real() {
    let base = private_dir();
    let spool = base.path().join("spool");
    std::fs::create_dir(&spool).unwrap();
    // Any group or world bit, a set-id or sticky bit, or a missing owner bit (L5).
    for mode in [0o750, 0o705, 0o701, 0o777, 0o1700, 0o2700, 0o600, 0o500, 0o300] {
        std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(list_requests(&spool, &me()).unwrap_err().code(), "spool_custody", "{mode:o}");
    }
    std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(list_requests(&spool, &me()).unwrap().is_empty());
    // Owned by someone else (the custodian named here is not this test's user).
    let other = Custody::for_test(nix::unistd::geteuid().as_raw().wrapping_add(1), nix::unistd::getegid().as_raw());
    assert_eq!(list_requests(&spool, &other).unwrap_err().code(), "spool_custody");
    // A symlink to a good directory.
    let link = base.path().join("link");
    std::os::unix::fs::symlink(&spool, &link).unwrap();
    assert_eq!(list_requests(&link, &me()).unwrap_err().code(), "spool_custody");
    // Relative paths.
    assert_eq!(list_requests(Path::new("spool"), &me()).unwrap_err().code(), "spool_custody");
    // Production custody insists on root ownership, and on root-owned ancestors.
    assert_eq!(list_requests(&spool, &Custody::ROOT).unwrap_err().code(), "spool_custody");
}

#[test]
fn request_files_must_be_private_single_regular_files_and_are_removed() {
    let spool = private_dir();
    let dir = spool.path();
    let good = unblock_line(outside());

    let p = put(dir, "ok.req", &good, 0o600);
    assert_eq!(take_request(&p, &me()).unwrap(), good.as_bytes());
    assert!(!p.exists(), "removed after reading");

    for mode in [0o644, 0o640, 0o604, 0o400, 0o700, 0o4600] {
        let p = put(dir, "mode.req", &good, mode);
        assert_eq!(take_request(&p, &me()).unwrap_err().code(), "request_mode", "{mode:o}");
        assert!(!p.exists());
    }

    let p = put(dir, "owner.req", &good, 0o600);
    let stranger = Custody::for_test(nix::unistd::geteuid().as_raw().wrapping_add(1), nix::unistd::getegid().as_raw());
    assert_eq!(take_request(&p, &stranger).unwrap_err().code(), "request_owner");
    let p = put(dir, "group.req", &good, 0o600);
    let wrong_group = Custody::for_test(nix::unistd::geteuid().as_raw(), nix::unistd::getegid().as_raw().wrapping_add(1));
    assert_eq!(take_request(&p, &wrong_group).unwrap_err().code(), "request_owner");

    // A second hard link: refused, and only the spool's name is removed.
    let outside_copy = private_dir();
    let p = put(dir, "linked.req", &good, 0o600);
    std::fs::hard_link(&p, outside_copy.path().join("keep")).unwrap();
    assert_eq!(take_request(&p, &me()).unwrap_err().code(), "request_links");
    assert!(!p.exists() && outside_copy.path().join("keep").exists());

    // A symlink: refused and removed, its target left alone.
    let target = put(outside_copy.path(), "target", &good, 0o600);
    let link = dir.join("sym.req");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(take_request(&link, &me()).unwrap_err().code(), "request_symlink");
    assert!(link.symlink_metadata().is_err() && target.exists());

    // A named pipe: refused (not regular), removed, never blocks.
    let fifo = dir.join("fifo.req");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    assert_eq!(take_request(&fifo, &me()).unwrap_err().code(), "request_not_regular");
    assert!(fifo.symlink_metadata().is_err());

    // An empty directory: refused before any open, and removed so the path unit's `*.req`
    // glob cannot fire on it again.
    let d = dir.join("dir.req");
    std::fs::create_dir(&d).unwrap();
    assert_eq!(take_request(&d, &me()).unwrap_err().code(), "request_not_regular");
    assert!(d.symlink_metadata().is_err());
    // A non-empty directory: refused, never recursed into, moved to a hidden name.
    let full = dir.join("full.req");
    std::fs::create_dir(&full).unwrap();
    std::fs::write(full.join("inner"), "x").unwrap();
    let ino = full.symlink_metadata().unwrap().ino();
    assert_eq!(take_request(&full, &me()).unwrap_err().code(), "request_not_regular");
    assert!(full.symlink_metadata().is_err());
    let hidden = dir.join(format!(".stray-{ino}-full.req"));
    assert_eq!(std::fs::read(hidden.join("inner")).unwrap(), b"x");
    assert!(list_requests(dir, &me()).unwrap().is_empty(), "nothing left that looks like a request");
    std::fs::remove_dir_all(&hidden).unwrap();

    // Too large.
    let p = put(dir, "big.req", &"x".repeat(MAX_REQUEST_BYTES + 1), 0o600);
    assert_eq!(take_request(&p, &me()).unwrap_err().code(), "request_too_large");
    assert!(!p.exists());
}

#[test]
fn the_spool_is_handled_once_with_unblocks_first() {
    let spool = private_dir();
    let dir = spool.path();
    let mut e = Env::new();
    let mut nft = FakeNft::default();

    // Run 1: a signed block and a refused file.
    let (raw, env) = block(OUTSIDE, 900);
    put(dir, "a-block.req", &block_line(&raw, &env), 0o600);
    put(dir, "b-bad.req", "nonsense\n", 0o600);
    put(dir, ".c.tmp", "in progress", 0o600);
    put(dir, "notes.txt", "ignored", 0o600);
    let out = run_spool(dir, &me(), &mut e.ctx(NOW), &mut nft, &mut |_| {}).unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out.first().unwrap().line(), "spud-block-apply kind=unknown result=request_invalid");
    let applied = out.get(1).unwrap();
    assert_eq!((applied.kind, applied.result, applied.address), ("block", "applied", Some(outside())));
    assert!(applied.line().starts_with("spud-block-apply kind=block result=applied address=8.8.4.4 seconds=900 ends_at="));
    let left: BTreeSet<String> = std::fs::read_dir(dir).unwrap().map(|d| d.unwrap().file_name().into_string().unwrap()).collect();
    assert_eq!(left, BTreeSet::from([".c.tmp".to_string(), "notes.txt".to_string()]));

    // Run 2: the same signed block again (a replay) and an early unblock, in the opposite name
    // order: the unblock runs first, the replay is refused.
    put(dir, "a-replay.req", &block_line(&raw, &env), 0o600);
    put(dir, "z-unblock.req", &unblock_line(outside()), 0o600);
    let out = run_spool(dir, &me(), &mut e.ctx(NOW + 10), &mut nft, &mut |_| {}).unwrap();
    let lines: Vec<String> = out.iter().map(Outcome::line).collect();
    assert_eq!(
        lines,
        [
            "spud-block-apply kind=unblock result=removed address=8.8.4.4",
            "spud-block-apply kind=block result=manifest_replayed",
        ]
    );
    assert!(nft.elements.is_empty());

    // Run 3: unblock of an address that is not there changes nothing.
    put(dir, "u.req", &unblock_line("1.1.1.2".parse().unwrap()), 0o600);
    let out = run_spool(dir, &me(), &mut e.ctx(NOW + 20), &mut nft, &mut |_| {}).unwrap();
    assert_eq!(out.first().unwrap().result, "already_gone");
    assert!(!nft.commands.iter().any(|c| c.starts_with("delete element inet spudguard_block v4 { 1.1.1.2")));
}

#[test]
fn an_unsigned_unblock_can_only_shorten() {
    let mut nft = FakeNft::default();
    // No table: nothing created, nothing changed.
    assert_eq!(unblock(&mut nft, outside()).unwrap(), Unblocked::AlreadyGone);
    assert_eq!(nft.commands, ["list tables"]);
    // With a block in force it removes exactly that element.
    let mut e = Env::new();
    let (raw, env) = block(OUTSIDE, 900);
    e.apply(&raw, &env, &mut nft, NOW).unwrap();
    nft.commands.clear();
    assert_eq!(unblock(&mut nft, outside()).unwrap(), Unblocked::Removed);
    let changes: Vec<&String> = nft.commands.iter().filter(|c| !c.starts_with("list")).collect();
    assert_eq!(changes, ["delete element inet spudguard_block v4 { 8.8.4.4 }\n"]);
}

// ---- Unblocks survive broken state and passing failures (M3) ----

#[test]
fn an_unblock_runs_when_the_block_state_is_broken() {
    let spool = private_dir();
    let dir = spool.path();
    let mut e = Env::new();
    let mut nft = FakeNft::default();
    let (raw, env) = block(OUTSIDE, 900);
    e.apply(&raw, &env, &mut nft, NOW).unwrap();
    // The state directory, journal, caps or clock failed: every block is refused with that
    // code, and the unblock still runs.
    for code in ["state_custody", "nonce_directory", "day_caps_directory", "clock_before_epoch"] {
        if nft.elements.is_empty() {
            nft.elements.push((outside(), 900));
        }
        let (raw2, env2) = block("1.1.1.2", 900);
        put(dir, "a-block.req", &block_line(&raw2, &env2), 0o600);
        put(dir, "b-unblock.req", &unblock_line(outside()), 0o600);
        let never = SiteAddresses::empty_supplied();
        let keys = ring();
        let mut ctx = Context {
            machine: MACHINE,
            switch: Switch::On,
            keys: &keys,
            time_trusted: true,
            never: &never,
            state: Err(Rejected::new(code)),
        };
        let out = run_spool(dir, &me(), &mut ctx, &mut nft, &mut |_| {}).unwrap();
        let lines: Vec<String> = out.iter().map(Outcome::line).collect();
        assert_eq!(
            lines,
            [
                "spud-block-apply kind=unblock result=removed address=8.8.4.4".to_string(),
                format!("spud-block-apply kind=block result={code}"),
            ]
        );
        assert!(nft.elements.is_empty());
        assert!(list_requests(dir, &me()).unwrap().is_empty(), "both files handled");
        assert!(!nft.commands.iter().any(|c| c.contains("1.1.1.2")), "the block never reached nft");
    }
}

#[test]
fn an_unblock_file_stays_until_the_unblock_is_done() {
    let spool = private_dir();
    let dir = spool.path();
    let mut e = Env::new();
    let mut nft = FakeNft::default();
    let (raw, env) = block(OUTSIDE, 900);
    e.apply(&raw, &env, &mut nft, NOW).unwrap();

    // nft fails once: the unblock is reported, its file kept for the next run.
    nft.fail_deletes = 1;
    let req = put(dir, "u.req", &unblock_line(outside()), 0o600);
    let out = run_spool(dir, &me(), &mut e.ctx(NOW + 5), &mut nft, &mut |_| {}).unwrap();
    assert_eq!(out.first().unwrap().line(), "spud-block-apply kind=unblock result=process_failed address=8.8.4.4 kept=retry");
    assert!(out.first().unwrap().kept);
    assert!(req.exists(), "kept for retry");
    assert_eq!(nft.elements.len(), 1);

    // The next run (the path unit starts it while the file is there) finishes it and removes it.
    let out = run_spool(dir, &me(), &mut e.ctx(NOW + 7), &mut nft, &mut |_| {}).unwrap();
    assert_eq!(out.first().unwrap().line(), "spud-block-apply kind=unblock result=removed address=8.8.4.4");
    assert!(!req.exists());
    assert!(nft.elements.is_empty());

    // Nothing to remove: final, file removed.
    let req = put(dir, "u2.req", &unblock_line(outside()), 0o600);
    let out = run_spool(dir, &me(), &mut e.ctx(NOW + 8), &mut nft, &mut |_| {}).unwrap();
    assert_eq!((out.first().unwrap().result, out.first().unwrap().kept), ("already_gone", false));
    assert!(!req.exists());

    // A table of a shape this applier must not touch: final (retrying cannot help), removed.
    let mut other = FakeNft { present: true, hostblock_shape: true, ..FakeNft::default() };
    let req = put(dir, "u3.req", &unblock_line(outside()), 0o600);
    let out = run_spool(dir, &me(), &mut e.ctx(NOW + 9), &mut other, &mut |_| {}).unwrap();
    assert_eq!((out.first().unwrap().result, out.first().unwrap().kept), ("block_table_unexpected", false));
    assert!(!req.exists());

    // A block request is still removed before it is acted on, even when it then fails.
    let mut broken = FakeNft { fail_deletes: 0, lose_adds: true, ..FakeNft::default() };
    let mut e2 = Env::new();
    let (raw2, env2) = block(OUTSIDE, 900);
    let req = put(dir, "b.req", &block_line(&raw2, &env2), 0o600);
    let out = run_spool(dir, &me(), &mut e2.ctx(NOW), &mut broken, &mut |_| {}).unwrap();
    assert_eq!((out.first().unwrap().result, out.first().unwrap().kept), ("block_readback_failed", false));
    assert!(!req.exists());
}

#[test]
fn a_failed_discard_marks_kept_so_the_applier_backs_off() {
    let spool = private_dir();
    let dir = spool.path();
    let mut e = Env::new();
    let mut nft = FakeNft::default();
    // A non-empty stray `*.req` directory whose `.stray-<ino>-<name>` destination already exists
    // cannot be discarded and stays in the spool; `run_spool` must mark `kept = true` so `main`
    // sleeps `RETRY_BACKOFF_MS` instead of spinning tight.
    let stuck = dir.join("stuck.req");
    std::fs::create_dir(&stuck).unwrap();
    std::fs::write(stuck.join("inner"), "x").unwrap();
    let ino = stuck.symlink_metadata().unwrap().ino();
    let collision = dir.join(format!(".stray-{ino}-stuck.req"));
    std::fs::write(&collision, "occupied").unwrap();
    let out = run_spool(dir, &me(), &mut e.ctx(NOW), &mut nft, &mut |_| {}).unwrap();
    assert_eq!(out.len(), 1);
    let o = out.first().unwrap();
    assert_eq!((o.kind, o.result, o.kept), ("unknown", "request_remove_failed", true));
    assert_eq!(o.line(), "spud-block-apply kind=unknown result=request_remove_failed kept=retry");
    assert!(stuck.exists(), "still in spool after failed discard");
    std::fs::remove_dir_all(&stuck).unwrap();
    std::fs::remove_file(&collision).unwrap();
}

#[test]
fn a_kept_unblock_file_replaced_by_a_new_request_is_left_for_the_next_run() {
    let spool = private_dir();
    let dir = spool.path();
    let p = put(dir, "u.req", &unblock_line(outside()), 0o600);
    let m = p.symlink_metadata().unwrap();
    // A writer renames a new request over the same name after it was read.
    let tmp = put(dir, ".u.tmp", &unblock_line("1.1.1.2".parse().unwrap()), 0o600);
    std::fs::rename(&tmp, &p).unwrap();
    remove_if_same(&p, m.dev(), m.ino()).unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), unblock_line("1.1.1.2".parse().unwrap()));
    // The one that was read is removed.
    let m2 = p.symlink_metadata().unwrap();
    remove_if_same(&p, m2.dev(), m2.ino()).unwrap();
    assert!(!p.exists());
    // Already gone is fine.
    remove_if_same(&p, m2.dev(), m2.ino()).unwrap();
}

/// A backend that logs each nft command into a log shared with the outcome callback.
struct Logged {
    inner: FakeNft,
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

impl CommandBackend for Logged {
    fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
        let r = self.inner.execute(spec);
        if let Some(c) = self.inner.commands.last() {
            self.log.borrow_mut().push(format!("nft: {}", c.trim_end()));
        }
        r
    }
}

#[test]
fn each_outcome_is_emitted_the_moment_it_is_known() {
    let spool = private_dir();
    let dir = spool.path();
    let mut e = Env::new();
    let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut nft = Logged { inner: FakeNft::default(), log: log.clone() };
    nft.inner.present = true;
    nft.inner.elements.push(("1.1.1.2".parse().unwrap(), 900));
    let (raw, env) = block(OUTSIDE, 900);
    put(dir, "a-block.req", &block_line(&raw, &env), 0o600);
    put(dir, "b-bad.req", "nonsense\n", 0o600);
    put(dir, "c-unblock.req", &unblock_line("1.1.1.2".parse().unwrap()), 0o600);
    let sink = log.clone();
    let out = run_spool(dir, &me(), &mut e.ctx(NOW), &mut nft, &mut |o| sink.borrow_mut().push(format!("emit: {}", o.line())))
        .unwrap();
    let log = log.borrow();
    let at = |needle: &str| log.iter().position(|l| l.starts_with(needle)).unwrap_or_else(|| panic!("{needle} in {log:?}"));
    // The refused file is reported before any nft command; the unblock is reported before the
    // block's first command; the block is reported after its element was added.
    assert!(at("emit: spud-block-apply kind=unknown") < at("nft: "));
    assert!(at("emit: spud-block-apply kind=unblock result=removed") < at("nft: add element"));
    assert!(at("nft: add element") < at("emit: spud-block-apply kind=block result=applied"));
    let emitted: Vec<&String> = log.iter().filter(|l| l.starts_with("emit: ")).collect();
    assert_eq!(emitted.len(), out.len());
}

// ---- Bounded reads (L5) ----

#[test]
fn local_files_are_read_with_a_bound() {
    let d = private_dir();
    let ok = put(d.path(), "ok", &"x".repeat(100), 0o600);
    assert_eq!(read_bounded(&ok, 100, "x_unreadable").unwrap().len(), 100);
    let long = read_bounded(&ok, 99, "x_unreadable").unwrap_err();
    assert_eq!(long.code(), "x_unreadable", "longer than the bound is refused, not truncated");
    assert!(read_bounded(&d.path().join("missing"), 100, "x_unreadable").is_err());
    let fifo = d.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    assert!(read_bounded(&fifo, 100, "x_unreadable").is_err(), "a pipe is refused without blocking");
    assert!(read_bounded(d.path(), 100, "x_unreadable").is_err());
    assert_eq!(MAX_UTMP_BYTES, hostblock::UTMP_RECORD * 4096);
}

// ---- The real nft, in a private network namespace. ----

const CHILD: &str = "SG_BLOCKAPPLY_NETNS_CHILD";

fn sh(program: &str, args: &[&str]) -> std::process::Output {
    std::process::Command::new(program).args(args).env_clear().output().unwrap()
}

/// Hash of the ruleset with our table taken out (what the drills compare).
fn ruleset_outside_ours(nft: &str) -> String {
    let raw = sh(nft, &["-j", "list", "ruleset"]).stdout;
    let v = spud_proto::strict::parse(&raw, &spud_proto::strict::Limits::with_max_bytes(1 << 20)).unwrap();
    let kept: Vec<Value> = v
        .get("nftables")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .filter(|item| {
            item.get("metainfo").is_none()
                && !item.as_object().unwrap().values().any(|o| {
                    o.get("table").and_then(Value::as_str) == Some(TABLE)
                        || (o.get("name").and_then(Value::as_str) == Some(TABLE) && item.get("table").is_some())
                })
        })
        .cloned()
        .collect();
    spud_proto::digest::sha256_hex(spud_proto::canonical(&Value::Array(kept)).unwrap().as_bytes()).as_str().to_owned()
}

/// Run as `sg-cargo test -p spud-execd --lib blockapply_real_nft_in_a_private_network_namespace`
/// with `--ignored` passed to the test binary directly. It re-runs itself under `unshare -Urn`;
/// everything that changes a firewall happens in that new, empty network namespace, which
/// disappears with the process.
#[test]
#[ignore = "needs unshare -Urn and nft: blockapply_real_nft_in_a_private_network_namespace"]
fn blockapply_real_nft_in_a_private_network_namespace() {
    if std::env::var_os(CHILD).is_none() {
        let here = std::fs::read_link("/proc/self/ns/net").unwrap();
        let status = std::process::Command::new("/usr/bin/unshare")
            .args(["-Urn"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "blockapply::tests::blockapply_real_nft_in_a_private_network_namespace",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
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

    // Someone else's table, which must be left exactly as it is.
    let other = "table inet someone_else {\n set friends { type ipv4_addr; elements = { 9.9.9.200 } }\n chain input { type filter hook input priority 0; policy accept; ip saddr @friends accept; }\n}\n";
    let mut child = std::process::Command::new(nft).args(["-f", "-"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), other.as_bytes()).unwrap();
    assert!(child.wait().unwrap().success());
    let before = sh(nft, &["-j", "list", "table", "inet", "someone_else"]).stdout;
    let hash_before = ruleset_outside_ours(nft);

    // A loopback path for a real packet from the blocked address.
    assert!(sh("/usr/bin/ip", &["link", "set", "lo", "up"]).status.success());
    assert!(sh("/usr/bin/ip", &["addr", "add", "8.8.4.4/32", "dev", "lo"]).status.success());
    let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(std::time::Duration::from_millis(300))).unwrap();
    let to = rx.local_addr().unwrap();
    let tx = std::net::UdpSocket::bind("8.8.4.4:0").unwrap();
    let mut buf = [0u8; 8];
    let mut delivered = |label: &str| {
        tx.send_to(label.as_bytes(), to).unwrap();
        rx.recv(&mut buf).is_ok()
    };
    assert!(delivered("open"), "loopback path must work before the block");

    // The real applier, through a real spool, with the bounded real runner.
    let spool = private_dir();
    let mut real = BlockNftProcess;
    let mut e = Env::new();
    let (raw, env) = block(OUTSIDE, 900);
    put(spool.path(), "b.req", &block_line(&raw, &env), 0o600);
    let out = run_spool(spool.path(), &me(), &mut e.ctx(NOW), &mut real, &mut |_| {}).unwrap();
    assert_eq!(out.first().unwrap().result, "applied", "{out:?}");
    let t = read_table(&mut real).unwrap();
    assert_eq!(t.elements.len(), 1);
    assert!(!delivered("blocked"), "the block must drop the packet");
    assert!(read_table(&mut real).unwrap().dropped_packets >= 1, "the rule counts the drop");

    // Early unblock through the spool: traffic flows again at once.
    put(spool.path(), "u.req", &unblock_line(outside()), 0o600);
    let out = run_spool(spool.path(), &me(), &mut e.ctx(NOW + 1), &mut real, &mut |_| {}).unwrap();
    assert_eq!(out.first().unwrap().result, "removed");
    assert!(delivered("again"));

    // The kernel timeout ends a block with no program running.
    run(&mut real, &ARGV_APPLY, add_script(outside(), 2).into_bytes()).unwrap();
    assert!(!delivered("short"));
    std::thread::sleep(std::time::Duration::from_millis(3_500));
    assert!(read_table(&mut real).unwrap().elements.is_empty(), "the kernel removed the element by itself");
    assert!(delivered("expired"));

    // An element added by hand without a timeout still gets the set's 900 s default.
    let hand = sh(nft, &["add", "element", "inet", "spudguard_block", "v4", "{ 1.1.1.2 }"]);
    assert!(hand.status.success());
    let t = read_table(&mut real).unwrap();
    assert_eq!(t.elements.first().map(|e| e.timeout), Some(900));
    assert_eq!(unblock(&mut real, "1.1.1.2".parse().unwrap()).unwrap(), Unblocked::Removed);

    // Someone else's table and the rest of the ruleset are exactly as they were.
    assert_eq!(sh(nft, &["-j", "list", "table", "inet", "someone_else"]).stdout, before);
    assert_eq!(ruleset_outside_ours(nft), hash_before);

    // A table of our name with another shape is refused and left alone.
    assert!(sh(nft, &["add", "rule", "inet", "spudguard_block", "input", "accept"]).status.success());
    let shaped = sh(nft, &["-j", "list", "table", "inet", "spudguard_block"]).stdout;
    let mut e2 = Env::new();
    let (raw3, env3) = block("1.1.1.2", 900);
    assert_eq!(e2.apply(&raw3, &env3, &mut real, NOW).unwrap_err().code, "block_table_unexpected");
    assert_eq!(sh(nft, &["-j", "list", "table", "inet", "spudguard_block"]).stdout, shaped);
    eprintln!("blockapply namespace test: all checks passed");
}

// ---- The circuit breaker ----

use crate::breaker_gate::tests as breaker;
use crate::circuit_breaker::{BreakerLimits, BreakerState, TripReason};

/// Puts a breaker in some state, and opens it.
type Close = fn(&Path) -> BreakerGate;
/// The breaker's home, and its gate.
fn guarded() -> (tempfile::TempDir, PathBuf, BreakerGate) {
    let (d, dir) = breaker::home();
    let gate = breaker::fresh(&dir);
    (d, dir, gate)
}
fn reopened(dir: &Path) -> BreakerGate {
    BreakerGate::open(dir, BreakerLimits::default())
}
fn signed(addr: &str, at: i64) -> (Vec<u8>, SignatureEnvelope) {
    let m = manifest(addr, 900, MACHINE, at);
    (m.canonical_bytes().unwrap(), m.sign(&key(), "auto-1").unwrap())
}
fn changes(nft: &FakeNft) -> usize {
    nft.commands.iter().filter(|c| !c.starts_with("list")).count()
}

#[test]
fn a_breaker_that_is_not_closed_stops_a_block_before_the_firewall_changes() {
    let doors: [(&str, Close); 4] = [
        ("human_approval_required", |d| {
            breaker::trip(d);
            reopened(d)
        }),
        ("breaker_state_corrupt", |d| {
            breaker::damage(d);
            reopened(d)
        }),
        ("breaker_dir_custody", |d| reopened(&d.join("absent"))),
        ("breaker_config_invalid", |_| BreakerGate::unusable("breaker_config_invalid")),
    ];
    for (code, close) in doors {
        let mut e = Env::new();
        let mut nft = FakeNft::default();
        let (_d, dir, _) = guarded();
        let mut gate = close(&dir);
        let (raw, env) = block(OUTSIDE, 900);
        let r = admit_and_block_guarded(&raw, &env, &mut e.ctx(NOW), &mut nft, Some(&mut gate)).unwrap_err();
        assert_eq!((r.code, r.address, changes(&nft)), (code, Some(outside()), 0));
        // The day's one block was not used up.
        let (raw, env) = block(OUTSIDE, 900);
        e.apply(&raw, &env, &mut nft, NOW).unwrap();
    }
}

#[test]
fn a_block_is_charged_before_the_firewall_changes_and_settled_after() {
    struct Watching(FakeNft, PathBuf, Vec<usize>);
    impl CommandBackend for Watching {
        fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
            if spec.argv == ARGV_APPLY {
                self.2.push(breaker::written(&self.1, ContainmentOutcome::Started));
            }
            self.0.execute(spec)
        }
    }
    let mut e = Env::new();
    let (_d, dir, mut gate) = guarded();
    let mut nft = Watching(FakeNft::default(), dir.clone(), vec![]);
    let (raw, env) = block(OUTSIDE, 900);
    admit_and_block_guarded(&raw, &env, &mut e.ctx(NOW), &mut nft, Some(&mut gate)).unwrap();
    assert_eq!(nft.2, [1, 1], "the table and the element");
    assert_eq!(breaker::written(&dir, ContainmentOutcome::Started), 0);
    assert_eq!(breaker::written(&dir, ContainmentOutcome::Applied), 1);
}

#[test]
fn blocks_that_fail_trip_the_breaker_at_its_threshold() {
    let mut e = Env::new();
    let (_d, dir, mut gate) = guarded();
    let mut nft = FakeNft { lose_adds: true, ..FakeNft::default() };
    for n in 0..2 {
        let now = NOW + n * 86_400;
        let (raw, env) = signed(OUTSIDE, now);
        let r = admit_and_block_guarded(&raw, &env, &mut e.ctx(now), &mut nft, Some(&mut gate)).unwrap_err();
        assert_eq!(r.code, "block_readback_failed");
        assert_eq!(breaker::state(&dir) == BreakerState::Closed, n == 0);
    }
    assert_eq!(breaker::written(&dir, ContainmentOutcome::ReadbackFailed), 2);
    let state = breaker::state(&dir);
    assert!(matches!(state, BreakerState::Tripped { reason: TripReason::ConsecutiveFailures, .. }), "{state:?}");
    let (before, now) = (changes(&nft), NOW + 5 * 86_400);
    let (raw, env) = signed(OUTSIDE, now);
    let r = admit_and_block_guarded(&raw, &env, &mut e.ctx(now), &mut nft, Some(&mut gate)).unwrap_err();
    assert_eq!((r.code, changes(&nft)), ("human_approval_required", before));
}

#[test]
fn an_unblock_runs_whatever_the_breaker_says() {
    let doors: [(&str, Close); 4] = [
        ("closed", reopened),
        ("tripped", |d| {
            breaker::trip(d);
            reopened(d)
        }),
        ("damaged", |d| {
            breaker::damage(d);
            reopened(d)
        }),
        ("unusable", |_| BreakerGate::unusable("breaker_config_invalid")),
    ];
    for (name, close) in doors {
        let mut e = Env::new();
        let mut nft = FakeNft::default();
        let (_d, dir, mut gate) = guarded();
        let (raw, env) = block(OUTSIDE, 900);
        admit_and_block_guarded(&raw, &env, &mut e.ctx(NOW), &mut nft, Some(&mut gate)).unwrap();
        let mut gate = close(&dir);
        let spool = private_dir();
        put(spool.path(), "u.req", &unblock_line(outside()), 0o600);
        let out = run_spool_guarded(spool.path(), &me(), &mut e.ctx(NOW), &mut nft, &mut |_| {}, Some(&mut gate)).unwrap();
        assert_eq!((out[0].result, out[0].kept, nft.elements.len()), ("removed", false, 0), "{name}");
        if matches!(name, "closed" | "tripped") {
            assert_eq!(breaker::written(&dir, ContainmentOutcome::Released), 1, "{name}");
        }
    }
}

#[test]
fn an_unblock_that_is_not_confirmed_trips_the_breaker() {
    let mut e = Env::new();
    let mut nft = FakeNft { fail_deletes: 1, ..FakeNft::default() };
    let (_d, dir, mut gate) = guarded();
    let (raw, env) = block(OUTSIDE, 900);
    admit_and_block_guarded(&raw, &env, &mut e.ctx(NOW), &mut nft, Some(&mut gate)).unwrap();
    let spool = private_dir();
    put(spool.path(), "u.req", &unblock_line(outside()), 0o600);
    for (result, left) in [("process_failed", 1), ("removed", 0)] {
        let out = run_spool_guarded(spool.path(), &me(), &mut e.ctx(NOW), &mut nft, &mut |_| {}, Some(&mut gate)).unwrap();
        assert_eq!((out[0].result, nft.elements.len()), (result, left));
        let state = breaker::state(&dir);
        assert!(matches!(state, BreakerState::Tripped { reason: TripReason::RollbackUnconfirmed, .. }), "{state:?}");
    }
    assert_eq!(breaker::written(&dir, ContainmentOutcome::Released), 1);
}

#[test]
fn a_spooled_block_passes_the_breaker() {
    let mut e = Env::new();
    let mut nft = FakeNft::default();
    let (_d, dir, mut gate) = guarded();
    breaker::trip(&dir);
    let spool = private_dir();
    let (raw, env) = block(OUTSIDE, 900);
    put(spool.path(), "b.req", &block_line(&raw, &env), 0o600);
    let out = run_spool_guarded(spool.path(), &me(), &mut e.ctx(NOW), &mut nft, &mut |_| {}, Some(&mut gate)).unwrap();
    assert_eq!((out[0].result, changes(&nft)), ("human_approval_required", 0));
}

#[test]
fn only_a_plain_on_or_off_switches_the_breaker() {
    let (_d, dir, _) = guarded();
    let code = |raw: Option<&[u8]>| {
        let at = Reading { now: NOW, trusted: true };
        parse_breaker(raw, &dir).map(|mut g| g.check(ContainmentClass::AddressBlock, OUTSIDE, at).map_err(|e| e.code()))
    };
    for off in [&b"off"[..], b"off\n"] {
        assert_eq!(code(Some(off)), None);
    }
    for on in [&b"on"[..], b"on\n"] {
        assert_eq!(code(Some(on)), Some(Ok(())));
    }
    for odd in [None, Some(&b""[..]), Some(b"yes\n"), Some(b"ON"), Some(b"on\n\n"), Some(b" off")] {
        assert_eq!(code(odd), Some(Err("breaker_config_invalid")), "{odd:?}");
    }
}

#[test]
fn leftovers_in_the_spool_do_not_hide_a_request() {
    let spool = private_dir();
    put(spool.path(), "u.req", &unblock_line(outside()), 0o600);
    for n in 0..4096 {
        std::fs::write(spool.path().join(format!(".{n}.req.tmp")), b"").unwrap();
    }
    assert_eq!(list_requests(spool.path(), &me()).unwrap(), [spool.path().join("u.req")]);
}
