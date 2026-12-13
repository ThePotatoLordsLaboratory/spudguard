//! Tests of the drill path on its own: the site section, every refusal, the budget and its
//! pre-write accounting, custody, the ledger, and the written line read back by the drill
//! checker and admitted by the applier's own standing admission on the drill machine.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::*;
use spud_execd::blockapply::{self, Request};
use spud_proto::{Rejected, types::ManifestId};
use spud_response::admission::NonceLedger;
use spud_response::auto::standing::{self, ExecutorRole, StandingKeyring, Switch};

const MACHINE: &str = "drill-guest.example.test";
const KEY_ID: &str = "drill-1";
const T0: i64 = 1_800_000_000;
const DRILL: Ipv4Addr = Ipv4Addr::new(8, 8, 4, 4);
const SECOND: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 2);
const REFUSED: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
const NEVER: &str = "gateway none\nname_server none\ntime_source none\nnotification_route none\nmanagement none\n\
                     approved_machine none\nsite_network none\nowner_session none\n";

pub(crate) fn profile_text(machine: &str, max: u32) -> String {
    format!(
        "{}\nmachine {machine}\nkey_id {KEY_ID}\nnot_before {}\nnot_after {}\ndrill_source {DRILL}\n\
         second_source {SECOND}\nrefused_source {REFUSED}\nmax_signatures {max}\n",
        blockdrill::PROFILE_SCHEMA,
        T0 - 60,
        T0 + 3600
    )
}

pub(crate) fn key() -> DrillKey {
    DrillKey::from_seed(KEY_ID, &[7u8; 32]).unwrap()
}

fn mode(path: &Path, m: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(m)).unwrap();
}

fn put(path: &Path, text: &str, m: u32) {
    std::fs::write(path, text).unwrap();
    mode(path, m);
}

/// A private tree with the five paths, written as a coordinator would: profile, never-file
/// and key 0600, outbox and state 0700.
pub(crate) struct Fx {
    _dir: tempfile::TempDir,
    pub root: PathBuf,
    pub paths: DrillPaths,
}

pub(crate) fn fx_for(machine: &str, max: u32) -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    mode(&root, 0o700);
    for d in ["cfg", "outbox", "state"] {
        std::fs::create_dir(root.join(d)).unwrap();
        mode(&root.join(d), 0o700);
    }
    let paths = DrillPaths {
        profile: root.join("cfg/profile"),
        never: root.join("cfg/never"),
        key: root.join("cfg/key"),
        outbox: root.join("outbox"),
        ledger: root.join("state/ledger.jsonl"),
    };
    put(&paths.profile, &profile_text(machine, max), 0o600);
    put(&paths.never, NEVER, 0o600);
    put(&paths.key, &key().encode_private(), 0o600);
    Fx { _dir: dir, root, paths }
}

fn fx() -> Fx {
    fx_for(MACHINE, 120)
}

/// This account, which owns every fixture file (root's place in production).
pub(crate) fn drill_uid() -> u32 {
    Ids::of_process().unwrap().uid
}

/// The drill path for a fixture written by this (unprivileged) account: the profile and
/// never-file custody names this account instead of root ([`Drill::config_uid`]).
pub(crate) fn drill(f: &Fx) -> Drill {
    let mut d = Drill::new(f.paths.clone());
    d.config_uid = drill_uid();
    d
}

fn digest() -> Sha256Hex {
    spud_proto::digest::sha256_hex(b"evidence")
}

fn case(n: u8) -> String {
    format!("evt-{}", format!("{n:02x}").repeat(32))
}

fn would<'a>(case: &'a str, machine: &'a str, address: Ipv4Addr, now: i64, d: &'a Sha256Hex) -> WouldBlock<'a> {
    WouldBlock { case_id: case, machine, address, seconds: 900, evidence_digest: d, now }
}

fn outbox(f: &Fx) -> Vec<String> {
    // A missing outbox (one custody case removes it) holds nothing.
    let Ok(dir) = std::fs::read_dir(&f.paths.outbox) else { return Vec::new() };
    let mut v: Vec<String> = dir.map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

fn rows(f: &Fx) -> Vec<serde_json::Value> {
    std::fs::read_to_string(&f.paths.ledger).unwrap_or_default().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn kinds(f: &Fx) -> Vec<(String, Option<String>)> {
    rows(f)
        .iter()
        .map(|r| (r["kind"].as_str().unwrap().to_owned(), r.get("code").and_then(|c| c.as_str()).map(str::to_owned)))
        .collect()
}

#[derive(Default)]
struct Nonces(BTreeSet<ManifestId>);
impl NonceLedger for Nonces {
    fn consume(&mut self, id: ManifestId, _: &Sha256Hex) -> Result<(), Rejected> {
        if self.0.insert(id) { Ok(()) } else { Err(Rejected::new("manifest_replayed")) }
    }
}

/// The drill machine's own admission of a line: the applier's strict parse, then the standing
/// admission (switch on, the drill key pinned, its own machine name), then its never-file.
pub(crate) fn applier_admits(line: &[u8], machine: &str, ring: &StandingKeyring, now: i64, nonces: &mut dyn NonceLedger) -> Result<(), Rejected> {
    let Request::Block { manifest, envelope } = blockapply::parse_request(line)? else {
        return Err(Rejected::new("not_a_block"));
    };
    let mut ctx = standing::Context {
        switch: Switch::On,
        keys: ring,
        role: ExecutorRole::HostFirewall { machine },
        now,
        time_trusted: true,
        nonces,
        max_block_seconds: blockapply::SET_TIMEOUT_SECONDS,
    };
    standing::admit(&manifest, &envelope, &mut ctx)?;
    blockapply::refuse_address(DRILL, &hostblock::parse_never_file(NEVER)?)
}

pub(crate) fn drill_ring() -> StandingKeyring {
    StandingKeyring::parse(&key().public_line(), &[]).unwrap()
}

/// The bridge's harness shape (`LINE_BLOCK` in `stagea3_common.py`): schema, `block`, a key id
/// of 1-64, a manifest of 1-200 and a signature of 1-6000 base64 characters, one newline.
pub(crate) fn bridge_shape(line: &str) -> bool {
    let Some(body) = line.strip_suffix('\n') else { return false };
    let f: Vec<&str> = body.split(' ').collect();
    let b64 = |s: &str, max: usize| (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    !body.contains('\n')
        && f.len() == 5
        && f[0] == "spudguard.block-request.v1"
        && f[1] == "block"
        && (1..=64).contains(&f[2].len())
        && f[2].bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && b64(f[3], 200)
        && b64(f[4], 6000)
}

// ---- The site section ----

fn section(over: &[(&str, &str)]) -> BlockDrillSection {
    let mut s = BlockDrillSection {
        profile_path: "/etc/spudguard-shadow/block-drill/profile".into(),
        never_path: "/etc/spudguard-shadow/block-drill/never".into(),
        key_path: "/run/credentials/spudguard-shadow.service/block-drill-key".into(),
        outbox_dir: "/var/lib/spudguard-shadow/block-drill-outbox".into(),
        ledger_path: "/var/lib/spudguard-shadow/block-drill-state/ledger.jsonl".into(),
    };
    for (k, v) in over {
        let slot = match *k {
            "profile_path" => &mut s.profile_path,
            "never_path" => &mut s.never_path,
            "key_path" => &mut s.key_path,
            "outbox_dir" => &mut s.outbox_dir,
            "ledger_path" => &mut s.ledger_path,
            _ => panic!("{k}"),
        };
        *slot = (*v).to_owned();
    }
    s
}

#[test]
fn the_site_section_takes_only_canonical_absolute_separate_paths() {
    section(&[]).validate().unwrap();
    for (key, value, reason) in [
        ("profile_path", "etc/spudguard-shadow/profile", "path_invalid"),
        ("profile_path", "/etc/spudguard-shadow/../profile", "path_invalid"),
        ("never_path", "/etc/spudguard-shadow/./never", "path_invalid"),
        ("key_path", "/run//credentials/key", "path_invalid"),
        ("key_path", "/run/credentials/key/", "path_invalid"),
        ("key_path", "/", "path_invalid"),
        ("key_path", "", "path_invalid"),
        ("outbox_dir", "/var/lib/spud guard/outbox", "path_invalid"),
        ("outbox_dir", "/var/lib/spudguard\n/outbox", "path_invalid"),
        ("ledger_path", "/etc/spudguard-shadow/block-drill/profile", "paths_repeated"),
        ("ledger_path", "/var/lib/spudguard-shadow/block-drill-outbox/ledger.jsonl", "inside_outbox"),
        ("key_path", "/var/lib/spudguard-shadow/block-drill-outbox/key", "inside_outbox"),
        ("outbox_dir", "/etc/spudguard-shadow", "inside_outbox"),
        ("ledger_path", "/var/lib/spudguard-shadow/block-drill-state/ledger.line", "line_name"),
    ] {
        let err = section(&[(key, value)]).validate().unwrap_err();
        assert!(err.ends_with(reason), "{key}={value:?}: {err}");
    }
    let long = format!("/{}", "a/".repeat(MAX_PATH_BYTES / 2 + 1));
    assert!(section(&[("profile_path", long.trim_end_matches('/'))]).validate().is_err());
}

// ---- A good would-block ----

#[test]
fn a_shadow_would_block_for_the_drill_machine_writes_one_line_the_applier_admits() {
    let f = fx();
    let mut d = drill(&f);
    let dg = digest();
    let c = case(1);
    let Outcome::Written { manifest_id, name } = d.on_would_block(&would(&c, MACHINE, DRILL, T0, &dg)) else {
        panic!("not written: {:?}", d.stats())
    };
    assert_eq!(name, format!("{manifest_id}.line"));
    assert!(outbox_name(&name));
    // Exactly one entry: no temporary file is left behind.
    assert_eq!(outbox(&f), vec![name.clone()]);
    let path = f.paths.outbox.join(&name);
    let m = std::fs::symlink_metadata(&path).unwrap();
    assert!(m.is_file());
    assert_eq!((m.mode() & 0o7777, m.nlink()), (0o600, 1));
    let line = std::fs::read_to_string(&path).unwrap();
    assert!(line.len() <= MAX_LINE_BYTES && bridge_shape(&line), "{line}");
    // The drill checker reads it back: the profile's machine, the drill source, within the window.
    let profile = DrillProfile::parse(&profile_text(MACHINE, 120)).unwrap();
    let facts = blockdrill::check_line(line.as_bytes(), &drill_ring(), &profile, T0 + 1).unwrap();
    assert_eq!((facts.machine.as_str(), facts.address, facts.seconds), (MACHINE, DRILL, 900));
    assert_eq!(facts.manifest_id.to_string(), manifest_id);
    assert!(facts.steps.contains(&Step::S1));
    assert_eq!(facts.not_after, T0 + TTL_SECONDS);
    // The applier on the drill machine admits it once; the single-use id then refuses it.
    let mut nonces = Nonces::default();
    applier_admits(line.as_bytes(), MACHINE, &drill_ring(), T0 + 2, &mut nonces).unwrap();
    assert_eq!(applier_admits(line.as_bytes(), MACHINE, &drill_ring(), T0 + 3, &mut nonces).unwrap_err().code(), "manifest_replayed");
    // Another machine's applier (its own name), and a production ring without the drill key.
    assert!(applier_admits(line.as_bytes(), "prod-host.example.test", &drill_ring(), T0 + 2, &mut Nonces::default()).is_err());
    let prod = StandingKeyring::parse(&DrillKey::from_seed("auto-1", &[3u8; 32]).unwrap().public_line(), &[]).unwrap();
    assert_eq!(applier_admits(line.as_bytes(), MACHINE, &prod, T0 + 2, &mut Nonces::default()).unwrap_err().code(), "unknown_key");
    // The ledger: the signature first, then the write.
    let r = rows(&f);
    assert_eq!(kinds(&f), vec![("signing".to_owned(), None), ("written".to_owned(), None)]);
    assert_eq!(r[0]["manifest_id"], manifest_id.as_str());
    assert_eq!(r[0]["used"], 1);
    assert_eq!(r[0]["line_sha256"], spud_proto::digest::sha256_hex(line.as_bytes()).as_str());
    assert_eq!(r[1]["name"], name.as_str());
    let lm = std::fs::symlink_metadata(&f.paths.ledger).unwrap();
    assert_eq!(lm.mode() & 0o7777, 0o600);
    assert_eq!(d.stats(), &Stats { signed: 1, written: 1, ..Stats::default() });
}

#[test]
fn a_0750_outbox_gets_0640_lines() {
    let f = fx();
    mode(&f.paths.outbox, 0o750);
    let dg = digest();
    let c = case(1);
    let Outcome::Written { name, .. } = drill(&f).on_would_block(&would(&c, MACHINE, DRILL, T0, &dg)) else { panic!() };
    assert_eq!(std::fs::metadata(f.paths.outbox.join(name)).unwrap().mode() & 0o7777, 0o640);
}

// ---- Refusals: nothing signed, nothing written, one ledger row ----

fn refused(f: &Fx, d: &mut Drill, w: &WouldBlock<'_>, code: &str) {
    match d.on_would_block(w) {
        Outcome::Refused(c) => assert_eq!(c, code),
        other => panic!("{code}: {other:?}"),
    }
    assert!(outbox(f).is_empty(), "{code}: nothing written");
}

#[test]
fn another_machine_another_address_or_a_closed_window_is_refused_and_recorded() {
    let f = fx();
    let mut d = drill(&f);
    let dg = digest();
    let c = case(1);
    // A production machine's would-block.
    refused(&f, &mut d, &would(&c, "prod-host.example.test", DRILL, T0, &dg), "drill_wrong_machine");
    // The second source, the refused source, a private address, any other address.
    for a in [SECOND, REFUSED, Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(192, 168, 1, 9), Ipv4Addr::new(9, 9, 9, 9)] {
        refused(&f, &mut d, &would(&c, MACHINE, a, T0, &dg), "drill_address_not_for_pipeline");
    }
    // The window: before it opens and from its end.
    refused(&f, &mut d, &would(&c, MACHINE, DRILL, T0 - 61, &dg), "drill_profile_outside_window");
    refused(&f, &mut d, &would(&c, MACHINE, DRILL, T0 + 3600, &dg), "drill_profile_outside_window");
    // A block length other than the class's.
    let mut w = would(&c, MACHINE, DRILL, T0, &dg);
    w.seconds = 901;
    refused(&f, &mut d, &w, "drill_seconds_out_of_range");
    // A case id the standing manifest cannot carry.
    refused(&f, &mut d, &would("case-1", MACHINE, DRILL, T0, &dg), "drill_case_id_invalid");
    let k = kinds(&f);
    assert_eq!(k.len(), 10);
    assert!(k.iter().all(|(kind, code)| kind == "refused" && code.is_some()));
    assert_eq!(d.stats().refused, 10);
    assert_eq!(d.stats().signed, 0);
    // After every refusal the same case still signs (none of them used the budget).
    assert!(matches!(d.on_would_block(&would(&c, MACHINE, DRILL, T0, &dg)), Outcome::Written { .. }));
}

#[test]
fn a_drill_source_on_the_never_file_or_a_bad_never_file_refuses() {
    let f = fx();
    let dg = digest();
    let c = case(1);
    put(&f.paths.never, &NEVER.replace("gateway none", &format!("gateway {DRILL}")), 0o600);
    let out = drill(&f).on_would_block(&would(&c, MACHINE, DRILL, T0, &dg));
    assert!(matches!(out, Outcome::Refused(_)), "{out:?}");
    assert!(outbox(&f).is_empty());
    // A short never-file (a list missing) and the refused source on a site list.
    put(&f.paths.never, &NEVER.replace("owner_session none\n", ""), 0o600);
    refused(&f, &mut drill(&f), &would(&c, MACHINE, DRILL, T0, &dg), "never_file_incomplete");
    put(&f.paths.never, &NEVER.replace("site_network none", "site_network 100.64.0.0/16"), 0o600);
    refused(&f, &mut drill(&f), &would(&c, MACHINE, DRILL, T0, &dg), "drill_profile_refused_source_on_site_list");
    // A bad profile.
    put(&f.paths.never, NEVER, 0o600);
    put(&f.paths.profile, &profile_text(MACHINE, 120).replace("max_signatures 120", "max_signatures 151"), 0o600);
    refused(&f, &mut drill(&f), &would(&c, MACHINE, DRILL, T0, &dg), "drill_profile_max_signatures");
    put(&f.paths.profile, "spudguard.block-drill-profile.v2\n", 0o600);
    refused(&f, &mut drill(&f), &would(&c, MACHINE, DRILL, T0, &dg), "drill_profile_invalid");
}

// ---- The budget and the pre-write accounting ----

#[test]
fn a_signature_counts_before_its_line_is_written_and_a_case_is_never_signed_twice() {
    let f = fx_for(MACHINE, 2);
    let dg = digest();
    let (a, b, c) = (case(1), case(2), case(3));
    let mut d = drill(&f);
    // The write fails after the signature is recorded: counted, and the case is answered.
    d.fail_write = true;
    assert_eq!(d.on_would_block(&would(&a, MACHINE, DRILL, T0, &dg)), Outcome::WriteFailed("drill_outbox_write_failed"));
    assert!(outbox(&f).is_empty());
    d.fail_write = false;
    refused(&f, &mut d, &would(&a, MACHINE, DRILL, T0 + 1, &dg), "drill_case_already_signed");
    assert!(matches!(d.on_would_block(&would(&b, MACHINE, DRILL, T0 + 2, &dg)), Outcome::Written { .. }));
    assert_eq!(outbox(&f).len(), 1);
    // Two signatures made of two: the budget is used up.
    let before = outbox(&f);
    assert_eq!(d.on_would_block(&would(&c, MACHINE, DRILL, T0 + 3, &dg)), Outcome::Refused("drill_profile_signatures_used"));
    assert_eq!(outbox(&f), before);
    assert_eq!(
        kinds(&f).into_iter().map(|(k, c)| format!("{k}:{}", c.unwrap_or_default())).collect::<Vec<_>>(),
        [
            "signing:",
            "write_failed:drill_outbox_write_failed",
            "refused:drill_case_already_signed",
            "signing:",
            "written:",
            "refused:drill_profile_signatures_used"
        ]
    );
    drop(d);
    // After a restart (the ledger read again): the same answers, nothing signed again.
    let mut again = drill(&f);
    assert_eq!(again.on_would_block(&would(&a, MACHINE, DRILL, T0 + 4, &dg)), Outcome::Refused("drill_case_already_signed"));
    assert_eq!(again.on_would_block(&would(&c, MACHINE, DRILL, T0 + 5, &dg)), Outcome::Refused("drill_profile_signatures_used"));
    assert_eq!(outbox(&f), before);
}

#[test]
fn a_line_is_never_written_over_an_existing_name() {
    let f = fx();
    let ids = Ids::of_process().unwrap();
    write_outbox(&f.paths.outbox, "x.line", b"first\n", ids).unwrap();
    assert_eq!(write_outbox(&f.paths.outbox, "x.line", b"second\n", ids), Err("drill_outbox_target_exists"));
    assert_eq!(std::fs::read(f.paths.outbox.join("x.line")).unwrap(), b"first\n");
    // A symlink in the way is not followed or replaced either.
    std::os::unix::fs::symlink(f.root.join("cfg/profile"), f.paths.outbox.join("y.line")).unwrap();
    assert_eq!(write_outbox(&f.paths.outbox, "y.line", b"third\n", ids), Err("drill_outbox_target_exists"));
    assert_eq!(std::fs::read_to_string(f.root.join("cfg/profile")).unwrap(), profile_text(MACHINE, 120));
    let mut names = outbox(&f);
    names.sort();
    assert_eq!(names, ["x.line", "y.line"]);
}

// ---- Custody ----

#[test]
fn loose_or_linked_files_and_directories_are_refused_before_anything_is_signed() {
    let dg = digest();
    let c = case(1);
    let w = || would(&c, MACHINE, DRILL, T0, &dg);
    let check = |setup: &dyn Fn(&Fx), code: &str| {
        let f = fx();
        setup(&f);
        let mut d = drill(&f);
        refused(&f, &mut d, &w(), code);
        // Nothing was signed: the ledger holds no signature.
        assert!(kinds(&f).iter().all(|(k, _)| k == "refused"), "{code}");
    };
    // The outbox: a symlink to a good directory, group- or world-writable, missing.
    check(&|f: &Fx| {
        let real = f.root.join("real-outbox");
        std::fs::create_dir(&real).unwrap();
        mode(&real, 0o700);
        std::fs::remove_dir(&f.paths.outbox).unwrap();
        std::os::unix::fs::symlink(&real, &f.paths.outbox).unwrap();
    }, "drill_outbox_custody");
    check(&|f: &Fx| mode(&f.paths.outbox, 0o770), "drill_outbox_custody");
    check(&|f: &Fx| mode(&f.paths.outbox, 0o755), "drill_outbox_custody");
    check(&|f: &Fx| mode(&f.paths.outbox, 0o1700), "drill_outbox_custody");
    check(&|f: &Fx| std::fs::remove_dir(&f.paths.outbox).unwrap(), "drill_outbox_custody");
    // The key: readable by the group or the world, group-writable, a symlink, a hard link.
    check(&|f: &Fx| mode(&f.paths.key, 0o640), "drill_key_custody");
    check(&|f: &Fx| mode(&f.paths.key, 0o644), "drill_key_custody");
    check(&|f: &Fx| mode(&f.paths.key, 0o620), "drill_key_custody");
    check(&|f: &Fx| mode(&f.paths.key, 0o700), "drill_key_custody");
    check(&|f: &Fx| {
        let real = f.root.join("cfg/real-key");
        std::fs::rename(&f.paths.key, &real).unwrap();
        std::os::unix::fs::symlink(&real, &f.paths.key).unwrap();
    }, "drill_key_custody");
    check(&|f: &Fx| std::fs::hard_link(&f.paths.key, f.root.join("cfg/key-copy")).unwrap(), "drill_key_custody");
    // The key file is a drill key or nothing: the pinned-keys line, another schema, a seed.
    for bad in [
        key().public_line(),
        key().encode_private().replace(blockdrill::KEY_SCHEMA, "spudguard.automation-key.v1"),
        format!("{} {KEY_ID}\n", blockdrill::KEY_SCHEMA),
    ] {
        check(&|f: &Fx| put(&f.paths.key, &bad, 0o600), "drill_key_invalid");
    }
    // A drill key of another id than the profile's.
    let other = DrillKey::from_seed("drill-2", &[8u8; 32]).unwrap().encode_private();
    check(&|f: &Fx| put(&f.paths.key, &other, 0o600), "drill_key_not_the_profiles");
    // The profile and the never-file: writable by others, linked, in a loose directory.
    check(&|f: &Fx| mode(&f.paths.profile, 0o620), "drill_profile_custody");
    check(&|f: &Fx| mode(&f.paths.profile, 0o602), "drill_profile_custody");
    check(&|f: &Fx| {
        let real = f.root.join("cfg/real-profile");
        std::fs::rename(&f.paths.profile, &real).unwrap();
        std::os::unix::fs::symlink(&real, &f.paths.profile).unwrap();
    }, "drill_profile_custody");
    check(&|f: &Fx| mode(&f.paths.never, 0o666), "drill_never_custody");
    check(&|f: &Fx| mode(&f.root.join("cfg"), 0o777), "drill_profile_custody");
    check(&|f: &Fx| std::fs::remove_file(&f.paths.profile).unwrap(), "drill_profile_unreadable");
    // Read-only modes are custody too.
    let f = fx();
    mode(&f.paths.key, 0o400);
    mode(&f.paths.profile, 0o444);
    let c = case(1);
    assert!(matches!(drill(&f).on_would_block(&would(&c, MACHINE, DRILL, T0, &dg)), Outcome::Written { .. }));
}

#[test]
fn the_key_rule_allows_only_this_account_or_root_with_this_group() {
    let f = fx();
    let me = Ids::of_process().unwrap();
    let m = |bits: u32| {
        mode(&f.paths.key, bits);
        std::fs::metadata(&f.paths.key).unwrap()
    };
    assert!(custody_ok(&m(0o600), me, Custody::Key));
    assert!(custody_ok(&m(0o400), me, Custody::Key));
    for bits in [0o640, 0o440, 0o604, 0o660, 0o700, 0o4600, 0o610] {
        assert!(!custody_ok(&m(bits), me, Custody::Key), "{bits:o}");
    }
    // Owned by root (as the file looks to an account that is not root): group-readable only
    // for this account's own group.
    if me.uid != 0 {
        let not_owner = Ids { uid: me.uid.wrapping_add(1), gid: me.gid };
        assert!(!custody_ok(&m(0o600), not_owner, Custody::Key), "another account's key");
        assert!(!custody_ok(&m(0o600), not_owner, Custody::Config { owner: not_owner.uid }), "another account's profile");
    }
}

#[test]
fn the_profile_and_never_file_are_root_only_outside_tests() {
    let f = fx();
    let me = Ids::of_process().unwrap();
    let root_only = Custody::Config { owner: CONFIG_OWNER };
    assert_eq!(CONFIG_OWNER, 0);
    assert_eq!(Drill::new(f.paths.clone()).config_uid, CONFIG_OWNER, "the default is root");
    if me.uid == 0 {
        return; // As root every fixture file is root's: nothing to tell apart.
    }
    let file = std::fs::metadata(&f.paths.profile).unwrap();
    let dir = std::fs::metadata(f.root.join("cfg")).unwrap();
    // A profile, never-file or directory owned by this (service) account is not root's.
    for bits in [0o600, 0o644, 0o400, 0o444] {
        mode(&f.paths.profile, bits);
        let m = std::fs::metadata(&f.paths.profile).unwrap();
        assert!(!custody_ok(&m, me, root_only), "{bits:o}");
        assert!(custody_ok(&m, me, Custody::Config { owner: me.uid }), "{bits:o}");
    }
    assert!(!dir_ok(&dir, me, root_only), "the directory too");
    assert!(dir_ok(&dir, me, Custody::Config { owner: me.uid }));
    // The key keeps its own rule: this account's directory is allowed for it.
    assert!(dir_ok(&dir, me, Custody::Key));
    assert!(file.is_file());
    // read_small refuses both, before reading a byte.
    mode(&f.paths.profile, 0o600);
    assert_eq!(read_small(&f.paths.profile, me, root_only, 4096).unwrap_err(), FileError::Custody);
    assert_eq!(read_small(&f.paths.never, me, root_only, 4096).unwrap_err(), FileError::Custody);
    assert!(read_small(&f.paths.key, me, Custody::Key, 4096).is_ok());
    // A drill path with the production default refuses this account's profile: nothing signed.
    let dg = digest();
    let c = case(1);
    let mut d = Drill::new(f.paths.clone());
    refused(&f, &mut d, &would(&c, MACHINE, DRILL, T0, &dg), "drill_profile_custody");
    assert!(kinds(&f).iter().all(|(k, _)| k == "refused"));
    assert_eq!(d.stats().signed, 0);
}

// ---- The ledger ----

#[test]
fn a_ledger_that_cannot_be_trusted_closes_the_drill_path() {
    let dg = digest();
    let c = case(1);
    let w = || would(&c, MACHINE, DRILL, T0, &dg);
    // Loose custody of the ledger or its directory; a torn or foreign row.
    for (setup, code) in [
        (Box::new(|f: &Fx| put(&f.paths.ledger, "", 0o644)) as Box<dyn Fn(&Fx)>, "drill_ledger_custody"),
        (Box::new(|f: &Fx| mode(&f.root.join("state"), 0o770)), "drill_ledger_dir_custody"),
        (Box::new(|f: &Fx| {
            std::fs::write(f.root.join("elsewhere"), "").unwrap();
            mode(&f.root.join("elsewhere"), 0o600);
            std::os::unix::fs::symlink(f.root.join("elsewhere"), &f.paths.ledger).unwrap();
        }), "drill_ledger_unreadable"),
        (Box::new(|f: &Fx| put(&f.paths.ledger, "{\"schema\":", 0o600)), "drill_ledger_invalid"),
        (Box::new(|f: &Fx| put(&f.paths.ledger, "{}\n", 0o600)), "drill_ledger_invalid"),
    ] {
        let f = fx();
        setup(&f);
        let mut d = drill(&f);
        assert_eq!(d.on_would_block(&w()), Outcome::Refused(code));
        assert!(outbox(&f).is_empty());
        assert_eq!(d.stats().refusals_not_written, 1);
    }
    // A ledger replaced while the manager runs: refused, and closed until restart.
    let f = fx();
    let mut d = drill(&f);
    assert!(matches!(d.on_would_block(&would(&case(1), MACHINE, DRILL, T0, &dg)), Outcome::Written { .. }));
    std::fs::rename(&f.paths.ledger, f.root.join("state/old")).unwrap();
    put(&f.paths.ledger, "", 0o600);
    let c2 = case(2);
    assert_eq!(d.on_would_block(&would(&c2, MACHINE, DRILL, T0, &dg)), Outcome::Refused("drill_ledger_replaced"));
    std::fs::rename(f.root.join("state/old"), &f.paths.ledger).unwrap();
    assert_eq!(d.on_would_block(&would(&c2, MACHINE, DRILL, T0, &dg)), Outcome::Refused("drill_ledger_replaced"));
    assert_eq!(outbox(&f).len(), 1);
}

#[test]
fn one_drill_path_holds_the_ledger_at_a_time() {
    let f = fx();
    let dg = digest();
    let (a, b) = (case(1), case(2));
    let mut first = drill(&f);
    assert!(matches!(first.on_would_block(&would(&a, MACHINE, DRILL, T0, &dg)), Outcome::Written { .. }));
    let mut second = drill(&f);
    assert_eq!(second.on_would_block(&would(&b, MACHINE, DRILL, T0, &dg)), Outcome::Refused("drill_ledger_locked"));
    drop(first);
    assert!(matches!(second.on_would_block(&would(&b, MACHINE, DRILL, T0, &dg)), Outcome::Written { .. }));
}

#[test]
fn refusal_rows_are_bounded() {
    let f = fx();
    let dg = digest();
    let c = case(1);
    let mut d = drill(&f);
    for _ in 0..MAX_REFUSAL_ROWS + 5 {
        let _ = d.on_would_block(&would(&c, "prod-host.example.test", DRILL, T0, &dg));
    }
    assert_eq!(u64::try_from(rows(&f).len()).unwrap(), MAX_REFUSAL_ROWS);
    assert_eq!(d.stats().refusals_not_written, 5);
    // The budget is untouched and the drill machine still signs.
    assert!(matches!(d.on_would_block(&would(&c, MACHINE, DRILL, T0, &dg)), Outcome::Written { .. }));
}

#[test]
fn without_an_identity_nothing_is_opened() {
    let f = fx();
    let dg = digest();
    let c = case(1);
    let mut d = Drill::with_ids(f.paths.clone(), None);
    assert_eq!(d.on_would_block(&would(&c, MACHINE, DRILL, T0, &dg)), Outcome::Refused("drill_identity_unknown"));
    assert!(!f.paths.ledger.exists());
    assert!(outbox(&f).is_empty());
}

// ---- Pass 2 (Neon Low-4, Low-5) ----

/// A ledger of `refused` rows that leaves fewer bytes free than one `signing` row needs.
fn nearly_full_ledger(f: &Fx) {
    let dg = digest();
    let c = case(9);
    let mut row = Row::new("refused", &would(&c, "prod-host.example.test", DRILL, T0, &dg));
    row.code = Some("drill_wrong_machine".to_owned());
    let mut one = serde_json::to_string(&row).unwrap();
    one.push('\n');
    let n = usize::try_from(MAX_LEDGER_BYTES).unwrap() / one.len();
    put(&f.paths.ledger, &one.repeat(n), 0o600);
    assert!(MAX_LEDGER_BYTES - u64::try_from(one.len() * n).unwrap() < u64::try_from(one.len()).unwrap());
}

#[test]
fn a_signing_row_that_cannot_be_appended_is_one_unrecorded_refusal() {
    let f = fx();
    nearly_full_ledger(&f);
    let before = std::fs::read(&f.paths.ledger).unwrap();
    let dg = digest();
    let c = case(1);
    let mut d = drill(&f);
    assert_eq!(d.on_would_block(&would(&c, MACHINE, DRILL, T0, &dg)), Outcome::Refused("drill_ledger_full"));
    assert!(outbox(&f).is_empty(), "the line never leaves");
    assert_eq!(std::fs::read(&f.paths.ledger).unwrap(), before, "nothing appended");
    let s = d.stats();
    assert_eq!((s.signed, s.written, s.refused, s.refusals_not_written), (0, 0, 1, 1), "{s:?}");
    assert_eq!(s.last_code, Some("drill_ledger_full"));
    assert_eq!(d.health()["poisoned"], "drill_ledger_full");
    // Closed until restart: the next would-block is one more unrecorded refusal.
    assert_eq!(d.on_would_block(&would(&case(2), MACHINE, DRILL, T0, &dg)), Outcome::Refused("drill_ledger_full"));
    assert_eq!((d.stats().refused, d.stats().refusals_not_written), (2, 2));
}

#[test]
fn a_ledger_whose_mode_changes_while_open_is_not_ours() {
    let f = fx();
    let dg = digest();
    let mut d = drill(&f);
    assert!(matches!(d.on_would_block(&would(&case(1), MACHINE, DRILL, T0, &dg)), Outcome::Written { .. }));
    mode(&f.paths.ledger, 0o644);
    assert_eq!(d.on_would_block(&would(&case(2), MACHINE, DRILL, T0, &dg)), Outcome::Refused("drill_ledger_replaced"));
    // Put back, still closed until restart.
    mode(&f.paths.ledger, 0o600);
    assert_eq!(d.on_would_block(&would(&case(2), MACHINE, DRILL, T0, &dg)), Outcome::Refused("drill_ledger_replaced"));
    assert_eq!(outbox(&f).len(), 1);
    assert_eq!(d.health()["poisoned"], "drill_ledger_replaced");
}

#[test]
fn a_ledger_past_the_limit_is_full_when_read_under_the_lock() {
    let f = fx();
    let big = format!("{}\n", "x".repeat(usize::try_from(MAX_LEDGER_BYTES).unwrap()));
    assert_eq!(u64::try_from(big.len()).unwrap(), MAX_LEDGER_BYTES + 1);
    put(&f.paths.ledger, &big, 0o600);
    let dg = digest();
    let mut d = drill(&f);
    assert_eq!(d.on_would_block(&would(&case(1), MACHINE, DRILL, T0, &dg)), Outcome::Refused("drill_ledger_full"));
    assert!(outbox(&f).is_empty());
    assert_eq!(d.stats().refusals_not_written, 1);
    // Exactly at the limit is not full (and is then read row by row: these are not rows).
    let at = format!("{}\n", "x".repeat(usize::try_from(MAX_LEDGER_BYTES).unwrap() - 1));
    put(&f.paths.ledger, &at, 0o600);
    assert_eq!(drill(&f).on_would_block(&would(&case(1), MACHINE, DRILL, T0, &dg)), Outcome::Refused("drill_ledger_invalid"));
}

#[test]
fn health_shows_counters_and_codes_only() {
    let f = fx();
    let dg = digest();
    let mut d = drill(&f);
    assert_eq!(
        d.health(),
        serde_json::json!({"signed": 0, "written": 0, "write_failed": 0, "refused": 0,
            "refusals_not_written": 0, "poisoned": null, "last_code": null})
    );
    assert!(matches!(d.on_would_block(&would(&case(1), MACHINE, DRILL, T0, &dg)), Outcome::Written { .. }));
    let _ = d.on_would_block(&would(&case(2), "prod-host.example.test", DRILL, T0, &dg));
    let h = d.health();
    assert_eq!(
        h,
        serde_json::json!({"signed": 1, "written": 1, "write_failed": 0, "refused": 1,
            "refusals_not_written": 0, "poisoned": null, "last_code": "drill_wrong_machine"})
    );
    let text = h.to_string();
    assert!(!text.contains('/') && !text.contains(KEY_ID), "{text}");
}
