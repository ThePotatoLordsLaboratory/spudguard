//! Tests of the drill signer: the profile, the drill-only key, each step's address, and a full
//! round trip of every signed line through the applier's own spool run (`run_spool`, with a fake
//! nft and a private temporary spool), so a line this module signs is exactly a line the applier
//! admits (or refuses with the code the drill expects).

use super::*;
use crate::blockapply::{BlockState, Context, Custody, DayCaps, Outcome};
use crate::cmd::{CommandBackend, CommandSpec};
use spud_response::admission::NonceLedger;
use spud_response::auto::standing::{ExecutorRole, Switch};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;

const MACHINE: &str = "drill-guest.example.test";
const KEY_ID: &str = "drill-1";
const T0: i64 = 1_800_000_000;
const DRILL: Ipv4Addr = Ipv4Addr::new(8, 8, 4, 4);
const SECOND: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 2);
/// In the shared address range: refused by the applier's compiled list.
const REFUSED: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);

fn profile_text() -> String {
    format!(
        "{PROFILE_SCHEMA}\n# drill window\nmachine {MACHINE}\nkey_id {KEY_ID}\nnot_before {}\nnot_after {}\n\
         drill_source {DRILL}\nsecond_source {SECOND}\nrefused_source {REFUSED}\nmax_signatures 120\n",
        T0 - 60,
        T0 + 3600
    )
}

fn profile() -> DrillProfile {
    DrillProfile::parse(&profile_text()).unwrap()
}

fn key() -> DrillKey {
    DrillKey::from_seed(KEY_ID, &[7u8; 32]).unwrap()
}

fn ring_of(k: &DrillKey) -> StandingKeyring {
    StandingKeyring::parse(&k.public_line(), &[]).unwrap()
}

fn req(step: Step, address: Ipv4Addr, now: i64) -> SignRequest<'static> {
    SignRequest {
        step,
        address,
        seconds: 900,
        case_id: CaseId::new_v4(),
        request_id: "drill-01-s1",
        evidence_digest: spud_proto::digest::sha256_hex(b"need"),
        record_digest: spud_proto::digest::sha256_hex(b"row"),
        now,
        ttl: 60,
        used: 0,
    }
}

// ---- The profile ----

#[test]
fn a_profile_parses_only_in_its_exact_form() {
    let p = profile();
    assert_eq!((p.machine.as_str(), p.key_id.as_str(), p.max_signatures), (MACHINE, KEY_ID, 120));
    assert_eq!((p.drill_source, p.second_source, p.refused_source), (DRILL, SECOND, REFUSED));
    let good = profile_text();
    let cases: Vec<(String, &str)> = vec![
        (good.replacen(PROFILE_SCHEMA, "spudguard.block-drill-profile.v2", 1), "drill_profile_invalid"),
        (good.replace("max_signatures 120\n", ""), "drill_profile_invalid"),
        (format!("{good}max_signatures 120\n"), "drill_profile_invalid"),
        (format!("{good}extra 1\n"), "drill_profile_invalid"),
        (good.replace("machine ", "machine  "), "drill_profile_invalid"),
        (good.replace("max_signatures 120", "max_signatures 0120"), "drill_profile_invalid"),
        (good.replace(&format!("not_before {}", T0 - 60), &format!("not_before +{}", T0 - 60)), "drill_profile_invalid"),
        (good.replace("drill_source 8.8.4.4", "drill_source 8.8.04.4"), "drill_profile_invalid"),
        (good.replace(&format!("not_after {}", T0 + 3600), &format!("not_after {}", T0 - 60)), "drill_profile_window"),
        (good.replace(&format!("not_after {}", T0 + 3600), &format!("not_after {}", T0 - 60 + 86_401)), "drill_profile_window"),
        (good.replace("max_signatures 120", "max_signatures 151"), "drill_profile_max_signatures"),
        (good.replace("max_signatures 120", "max_signatures 0"), "drill_profile_max_signatures"),
        // A refused drill or second source (private, shared, documentation) is never signable.
        (good.replace("drill_source 8.8.4.4", "drill_source 100.64.1.1"), "drill_profile_source_refused"),
        (good.replace("second_source 1.1.1.2", "second_source 192.0.2.7"), "drill_profile_source_refused"),
        (good.replace("second_source 1.1.1.2", "second_source 127.0.0.1"), "drill_profile_source_refused"),
        // The refused source must really be refused.
        (good.replace("refused_source 100.64.0.9", "refused_source 9.9.9.9"), "drill_profile_refused_source_not_refused"),
        // Refused, but not one the harness can route into its namespace safely.
        (good.replace("refused_source 100.64.0.9", "refused_source 127.0.0.9"), "drill_profile_refused_source_unsuitable"),
        (good.replace("refused_source 100.64.0.9", "refused_source 169.254.250.1"), "drill_profile_refused_source_unsuitable"),
        (good.replace("refused_source 100.64.0.9", "refused_source 224.0.0.9"), "drill_profile_refused_source_unsuitable"),
        (good.replace("refused_source 100.64.0.9", "refused_source 240.0.0.9"), "drill_profile_refused_source_unsuitable"),
        (good.replace("second_source 1.1.1.2", "second_source 8.8.4.4"), "drill_profile_sources_repeated"),
        ("x".repeat(MAX_FILE_BYTES + 1), "drill_profile_invalid"),
    ];
    for (text, code) in cases {
        assert_eq!(DrillProfile::parse(&text).unwrap_err().code(), code, "{text}");
    }
}

#[test]
fn the_signable_sources_must_pass_the_sites_never_lists() {
    let p = profile();
    let mut never = SiteAddresses::empty_supplied();
    p.check_site(&never).unwrap();
    never.gateways = Some(vec![SECOND]);
    assert!(p.check_site(&never).is_err());
    // A list that was not supplied refuses everything.
    let mut never = SiteAddresses::empty_supplied();
    never.name_servers = None;
    assert!(p.check_site(&never).is_err());
    // The refused source may be on no site list (its namespace route would hide it).
    let mut never = SiteAddresses::empty_supplied();
    never.site_networks = Some(vec!["100.64.0.0/16".parse().unwrap()]);
    assert_eq!(p.check_site(&never).unwrap_err().code(), "drill_profile_refused_source_on_site_list");
    let mut never = SiteAddresses::empty_supplied();
    never.owner_sessions = Some(vec![REFUSED]);
    assert_eq!(p.check_site(&never).unwrap_err().code(), "drill_profile_refused_source_on_site_list");
    // The documentation and private spaces are suitable refused sources.
    for r in ["192.0.2.10", "100.127.0.1"] {
        let text = profile_text().replace("refused_source 100.64.0.9", &format!("refused_source {r}"));
        DrillProfile::parse(&text).unwrap().check_site(&SiteAddresses::empty_supplied()).unwrap();
    }
}

#[test]
fn each_step_names_one_address_inside_the_window() {
    let p = profile();
    for (step, addr) in [(Step::S1, DRILL), (Step::C1, SECOND), (Step::C2, DRILL), (Step::S4, DRILL), (Step::S2, REFUSED)] {
        p.permit(step, addr, 900, T0, 0).unwrap();
        for other in [DRILL, SECOND, REFUSED, Ipv4Addr::new(9, 9, 9, 9)] {
            if other != addr {
                assert_eq!(p.permit(step, other, 900, T0, 0).unwrap_err().code(), "drill_address_not_for_step");
            }
        }
    }
    assert_eq!(p.permit(Step::S1, DRILL, 900, T0 - 61, 0).unwrap_err().code(), "drill_profile_outside_window");
    assert_eq!(p.permit(Step::S1, DRILL, 900, T0 + 3600, 0).unwrap_err().code(), "drill_profile_outside_window");
    assert_eq!(p.permit(Step::S1, DRILL, 59, T0, 0).unwrap_err().code(), "drill_seconds_out_of_range");
    assert_eq!(p.permit(Step::S1, DRILL, 901, T0, 0).unwrap_err().code(), "drill_seconds_out_of_range");
    assert_eq!(Step::parse("s3").unwrap_err().code(), "drill_step_unknown");
    assert_eq!(Step::ALL.map(Step::code), ["s1", "c1", "c2", "s4", "s2"]);
}

#[test]
fn the_manager_path_may_name_only_the_drill_source_on_the_drill_machine() {
    let p = profile();
    p.permit_pipeline(MACHINE, DRILL, 900, T0, 0).unwrap();
    assert_eq!(p.permit_pipeline("other-machine.example.test", DRILL, 900, T0, 0).unwrap_err().code(), "drill_wrong_machine");
    for a in [SECOND, REFUSED, Ipv4Addr::new(9, 9, 9, 9)] {
        assert_eq!(p.permit_pipeline(MACHINE, a, 900, T0, 0).unwrap_err().code(), "drill_address_not_for_pipeline");
    }
    assert_eq!(p.permit_pipeline(MACHINE, DRILL, 900, T0 + 3600, 0).unwrap_err().code(), "drill_profile_outside_window");
    let k = key();
    let mut r = req(Step::S1, DRILL, T0);
    sign_pipeline(&p, &k, MACHINE, &r).unwrap();
    r.address = SECOND;
    assert_eq!(sign_pipeline(&p, &k, MACHINE, &r).unwrap_err().code(), "drill_address_not_for_pipeline");
}

#[test]
fn the_gate_itself_enforces_the_signature_budget() {
    // Neon Pass 1, Review Point #7: the count the attended tool keeps reaches the gate, and the
    // gate refuses once the profile's `max_signatures` (120 here) is used up.
    let p = profile();
    p.permit(Step::S1, DRILL, 900, T0, 119).unwrap();
    assert_eq!(p.permit(Step::S1, DRILL, 900, T0, 120).unwrap_err().code(), "drill_profile_signatures_used");
    assert_eq!(p.permit(Step::S1, DRILL, 900, T0, u32::MAX).unwrap_err().code(), "drill_profile_signatures_used");
    p.permit_pipeline(MACHINE, DRILL, 900, T0, 119).unwrap();
    assert_eq!(p.permit_pipeline(MACHINE, DRILL, 900, T0, 120).unwrap_err().code(), "drill_profile_signatures_used");
    let k = key();
    let mut r = req(Step::S1, DRILL, T0);
    r.used = 120;
    assert_eq!(sign_step(&p, &k, &r).unwrap_err().code(), "drill_profile_signatures_used");
    assert_eq!(sign_pipeline(&p, &k, MACHINE, &r).unwrap_err().code(), "drill_profile_signatures_used");
    r.used = 119;
    sign_step(&p, &k, &r).unwrap();
}

// ---- The key ----

#[test]
fn only_a_drill_key_file_loads() {
    let k = key();
    let text = k.encode_private();
    assert!(text.starts_with(&format!("{KEY_SCHEMA} {KEY_ID} ")));
    let again = DrillKey::parse_private(&text).unwrap();
    assert_eq!(again.verifying_key(), k.verifying_key());
    assert_eq!(again.key_id(), KEY_ID);
    let seed = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    for bad in [
        // The pinned-keys format (or any other key file) is not a drill key.
        format!("{KEY_ID} {seed}\n"),
        format!("spudguard.automation-key.v1 {KEY_ID} {seed}\n"),
        format!("{KEY_SCHEMA} {KEY_ID} {seed}"),
        format!("{KEY_SCHEMA} {KEY_ID} {seed}\n\n"),
        format!("{KEY_SCHEMA}  {KEY_ID} {seed}\n"),
        format!("{KEY_SCHEMA} {KEY_ID} {seed} x\n"),
        format!("{KEY_SCHEMA} {KEY_ID} {}\n", base64::engine::general_purpose::STANDARD.encode([7u8; 31])),
        format!("{KEY_SCHEMA} bad/id {seed}\n"),
        format!("{KEY_SCHEMA} {KEY_ID} {}\n", seed.trim_end_matches('=')),
    ] {
        assert_eq!(DrillKey::parse_private(&bad).err().map(|e| e.code()), Some("drill_key_invalid"), "{bad:?}");
    }
    assert_eq!(k.public_line(), format!("{KEY_ID} {}\n", base64::engine::general_purpose::STANDARD.encode(k.verifying_key().to_bytes())));
    let g1 = DrillKey::generate("drill-g").unwrap();
    let g2 = DrillKey::generate("drill-g").unwrap();
    assert_ne!(g1.verifying_key(), g2.verifying_key());
}

// ---- Signing and checking a line ----

#[test]
fn a_signed_line_is_the_appliers_exact_request_and_checks_back() {
    let p = profile();
    let k = key();
    let s = sign_step(&p, &k, &req(Step::S1, DRILL, T0)).unwrap();
    assert!(s.line.starts_with("spudguard.block-request.v1 block drill-1 "));
    assert_eq!(s.line.matches('\n').count(), 1);
    assert!(s.line.ends_with('\n'));
    // The applier's own parser and the standing admission accept it on the drill machine.
    let Request::Block { manifest, envelope } = blockapply::parse_request(s.line.as_bytes()).unwrap() else {
        panic!("not a block")
    };
    assert_eq!(spud_proto::digest::sha256_hex(&manifest), s.facts.digest);
    let ring = ring_of(&k);
    let mut nonces = Nonces::default();
    let mut ctx = standing::Context {
        switch: Switch::On,
        keys: &ring,
        role: ExecutorRole::HostFirewall { machine: MACHINE },
        now: T0 + 5,
        time_trusted: true,
        nonces: &mut nonces,
        max_block_seconds: 900,
    };
    let admitted = standing::admit(&manifest, &envelope, &mut ctx).unwrap();
    assert_eq!(admitted.manifest().not_after, T0 + 60);
    assert_eq!(admitted.manifest().request_id, "drill-01-s1");
    // The same line a second time: the single-use id is burned.
    assert_eq!(standing::admit(&manifest, &envelope, &mut ctx).unwrap_err().code(), "manifest_replayed");
    // Two signatures of the same need never share an id.
    let s2 = sign_step(&p, &k, &req(Step::S1, DRILL, T0)).unwrap();
    assert_ne!(s.facts.manifest_id, s2.facts.manifest_id);
    let f = check_line(s.line.as_bytes(), &ring, &p, T0 + 59).unwrap();
    assert_eq!((f.address, f.seconds, f.machine.as_str(), f.steps.clone()), (DRILL, 900, MACHINE, vec![Step::S1, Step::C2, Step::S4]));
    assert_eq!(check_line(s.line.as_bytes(), &ring, &p, T0 + 60).unwrap_err().code(), "drill_line_expired_or_early");
    assert_eq!(check_line(s.line.as_bytes(), &ring, &p, T0 - 31).unwrap_err().code(), "drill_line_expired_or_early");
}

#[test]
fn a_line_is_checked_against_the_profiles_window_now_and_when_signed() {
    // Neon Pass 1 High #1: the profile's `[not_before, not_after)` binds the check of a line,
    // not only the signing. Both lines below are still inside their own 60-second validity.
    let k = key();
    let ring = ring_of(&k);
    let line = sign_step(&profile(), &k, &req(Step::S1, DRILL, T0)).unwrap().line;
    let with_window = |nb: i64, na: i64| {
        DrillProfile::parse(&profile_text().replace(
            &format!("not_before {}\nnot_after {}\n", T0 - 60, T0 + 3600),
            &format!("not_before {nb}\nnot_after {na}\n"),
        ))
        .unwrap()
    };
    // The window closed at T0 + 30: a check at T0 + 40 (the line itself valid until T0 + 60).
    let closed = with_window(T0 - 60, T0 + 30);
    check_line(line.as_bytes(), &ring, &closed, T0 + 29).unwrap();
    assert_eq!(check_line(line.as_bytes(), &ring, &closed, T0 + 30).unwrap_err().code(), "drill_profile_outside_window");
    assert_eq!(check_line(line.as_bytes(), &ring, &closed, T0 + 40).unwrap_err().code(), "drill_profile_outside_window");
    // Checked inside the window, but signed before it opened (T0 < not_before = T0 + 10).
    let later = with_window(T0 + 10, T0 + 3600);
    assert_eq!(check_line(line.as_bytes(), &ring, &later, T0 + 20).unwrap_err().code(), "drill_profile_outside_window");
    // And a check before the window opens.
    let future = with_window(T0 + 100, T0 + 3600);
    assert_eq!(check_line(line.as_bytes(), &ring, &future, T0 + 5).unwrap_err().code(), "drill_profile_outside_window");
}

#[test]
fn refusals_before_signing() {
    let p = profile();
    let k = key();
    let mut r = req(Step::C1, DRILL, T0);
    assert_eq!(sign_step(&p, &k, &r).unwrap_err().code(), "drill_address_not_for_step");
    r = req(Step::S1, DRILL, T0);
    r.ttl = MIN_TTL_SECONDS - 1;
    assert_eq!(sign_step(&p, &k, &r).unwrap_err().code(), "drill_ttl_out_of_range");
    r.ttl = MAX_TTL_SECONDS + 1;
    assert_eq!(sign_step(&p, &k, &r).unwrap_err().code(), "drill_ttl_out_of_range");
    r.ttl = 60;
    r.request_id = "drill 01";
    assert_eq!(sign_step(&p, &k, &r).unwrap_err().code(), "drill_request_id_invalid");
    let other = DrillKey::from_seed("drill-2", &[8u8; 32]).unwrap();
    assert_eq!(sign_step(&p, &other, &req(Step::S1, DRILL, T0)).unwrap_err().code(), "drill_key_not_the_profiles");
    assert_eq!(sign_step(&p, &k, &req(Step::S1, DRILL, T0 + 3600)).unwrap_err().code(), "drill_profile_outside_window");
}

#[test]
fn a_tampered_foreign_or_misdirected_line_fails_the_check() {
    let p = profile();
    let k = key();
    let ring = ring_of(&k);
    let line = sign_step(&p, &k, &req(Step::S1, DRILL, T0)).unwrap().line;
    // Signature bytes changed.
    let mut parts: Vec<String> = line.trim_end().split(' ').map(str::to_owned).collect();
    let sig = base64::engine::general_purpose::STANDARD.decode(&parts[3]).unwrap();
    let mut flipped = sig.clone();
    flipped[0] ^= 1;
    parts[3] = base64::engine::general_purpose::STANDARD.encode(&flipped);
    let bad = format!("{}\n", parts.join(" "));
    assert_eq!(check_line(bad.as_bytes(), &ring, &p, T0).unwrap_err().code(), "signature_invalid");
    // Signed by a key the drill machine does not pin.
    let other = DrillKey::from_seed(KEY_ID, &[9u8; 32]).unwrap();
    let foreign = sign_step(&p, &other, &req(Step::S1, DRILL, T0)).unwrap().line;
    assert_eq!(check_line(foreign.as_bytes(), &ring, &p, T0).unwrap_err().code(), "signature_invalid");
    // A ring that pins another id only (a production machine's ring).
    let prod = DrillKey::from_seed("auto-1", &[3u8; 32]).unwrap();
    assert_eq!(check_line(line.as_bytes(), &ring_of(&prod), &p, T0).unwrap_err().code(), "unknown_key");
    // A profile for another machine.
    let mut q = profile();
    q.machine = "other-machine.example.test".into();
    assert_eq!(check_line(line.as_bytes(), &ring, &q, T0).unwrap_err().code(), "drill_wrong_machine");
    // An unblock line is not a signed block.
    let ub = blockapply::unblock_line(DRILL);
    assert_eq!(check_line(ub.as_bytes(), &ring, &p, T0).unwrap_err().code(), "drill_line_not_a_block");
    // A line whose address left the profile (another drill's profile).
    let mut q = profile();
    q.drill_source = Ipv4Addr::new(9, 9, 9, 9);
    assert_eq!(check_line(line.as_bytes(), &ring, &q, T0).unwrap_err().code(), "drill_address_not_in_profile");
    // Two lines, or no newline.
    assert!(check_line(format!("{line}{line}").as_bytes(), &ring, &p, T0).is_err());
    assert!(check_line(line.trim_end().as_bytes(), &ring, &p, T0).is_err());
}

// ---- The round trip through the applier's own spool run ----

#[derive(Default)]
struct Nonces(BTreeSet<ManifestId>);
impl NonceLedger for Nonces {
    fn consume(&mut self, id: ManifestId, _: &Sha256Hex) -> Result<(), Rejected> {
        if self.0.insert(id) { Ok(()) } else { Err(Rejected::new("manifest_replayed")) }
    }
}

/// A small fake nft: our table, its set's elements, nothing else.
#[derive(Default)]
struct Nft {
    present: bool,
    elements: Vec<(Ipv4Addr, u64)>,
    scripts: Vec<String>,
}

impl CommandBackend for Nft {
    fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
        blockapply::validate_spec(spec)?;
        let argv: Vec<&str> = spec.argv.iter().map(String::as_str).collect();
        if argv == ["-j", "list", "tables"] {
            let t = if self.present { r#",{"table":{"family":"inet","name":"spudguard_block","handle":1}}"# } else { "" };
            return Ok(format!(r#"{{"nftables":[{{"metainfo":{{"version":"1.1.7"}}}}{t}]}}"#).into_bytes());
        }
        if argv == ["-j", "list", "table", "inet", "spudguard_block"] {
            if !self.present {
                return Err(Rejected::new("process_failed"));
            }
            let elems: Vec<String> = self
                .elements
                .iter()
                .map(|(a, t)| format!(r#"{{"elem":{{"val":"{a}","timeout":{t},"expires":{}}}}}"#, t - 1))
                .collect();
            let elem = if elems.is_empty() { String::new() } else { format!(r#","elem":[{}]"#, elems.join(",")) };
            return Ok(format!(
                r#"{{"nftables":[{{"metainfo":{{"version":"1.1.7"}}}},{{"table":{{"family":"inet","name":"spudguard_block","handle":1}}}},{{"chain":{{"family":"inet","table":"spudguard_block","name":"input","handle":2,"type":"filter","hook":"input","prio":-10,"policy":"accept"}}}},{{"set":{{"family":"inet","name":"v4","table":"spudguard_block","type":"ipv4_addr","handle":1,"size":64,"flags":["timeout"],"timeout":900{elem}}}}},{{"rule":{{"family":"inet","table":"spudguard_block","chain":"input","handle":3,"expr":[{{"match":{{"op":"==","left":{{"payload":{{"protocol":"ip","field":"saddr"}}}},"right":"@v4"}}}},{{"counter":{{"packets":0,"bytes":0}}}},{{"drop":null}}]}}}}]}}"#
            )
            .into_bytes());
        }
        let text = String::from_utf8(spec.stdin.clone()).map_err(|_| Rejected::new("process_failed"))?;
        self.scripts.push(text.clone());
        if text.starts_with("create table") {
            self.present = true;
        } else if let Some(rest) = text.strip_prefix("add element inet spudguard_block v4 { ") {
            let mut p = rest.split(' ');
            let a: Ipv4Addr = p.next().unwrap().parse().unwrap();
            p.next();
            let t: u64 = p.next().unwrap().trim_end_matches('s').parse().unwrap();
            self.elements.push((a, t));
        } else if let Some(rest) = text.strip_prefix("delete element inet spudguard_block v4 { ") {
            let a: Ipv4Addr = rest.trim_end_matches(" }\n").parse().unwrap();
            self.elements.retain(|(x, _)| *x != a);
        } else {
            panic!("unexpected script {text:?}");
        }
        Ok(Vec::new())
    }
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn me() -> Custody {
    Custody::for_test(nix::unistd::geteuid().as_raw(), nix::unistd::getegid().as_raw())
}

/// The drill machine's applier: its own ring (the drill key only), day caps, spool.
struct Applier {
    spool: tempfile::TempDir,
    _state: tempfile::TempDir,
    caps: DayCaps,
    ring: StandingKeyring,
    never: SiteAddresses,
    nonces: Nonces,
    nft: Nft,
}

impl Applier {
    fn new(ring: StandingKeyring) -> Self {
        let state = private_dir();
        let caps = DayCaps::open(state.path(), &me()).unwrap();
        Applier {
            spool: private_dir(),
            _state: state,
            caps,
            ring,
            never: SiteAddresses::empty_supplied(),
            nonces: Nonces::default(),
            nft: Nft::default(),
        }
    }

    /// Put one line in the spool exactly as the harness does (0600, renamed into place), then
    /// run the spool once at `now`.
    fn spool_and_run(&mut self, name: &str, line: &str, now: i64) -> Vec<Outcome> {
        let tmp = self.spool.path().join(format!(".{name}.tmp"));
        std::fs::write(&tmp, line).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&tmp, self.spool.path().join(format!("{name}.req"))).unwrap();
        let mut ctx = Context {
            machine: MACHINE,
            switch: Switch::On,
            keys: &self.ring,
            time_trusted: true,
            never: &self.never,
            state: Ok(BlockState { started: now, clock: Box::new(move || Ok(now)), nonces: &mut self.nonces, caps: &self.caps }),
        };
        let out = blockapply::run_spool(self.spool.path(), &me(), &mut ctx, &mut self.nft, &mut |_| {}).unwrap();
        assert_eq!(std::fs::read_dir(self.spool.path()).unwrap().count(), 0, "the spool is left empty");
        out
    }
}

#[test]
fn every_drill_step_round_trips_through_the_appliers_spool_run_with_the_expected_result() {
    let p = profile();
    let k = key();
    let mut a = Applier::new(ring_of(&k));
    let sign = |step: Step, addr: Ipv4Addr, now: i64| sign_step(&p, &k, &req(step, addr, now)).unwrap().line;
    // s1: applied, with the kernel timeout asked for.
    let out = a.spool_and_run("drill-01-s1", &sign(Step::S1, DRILL, T0), T0 + 2);
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].kind, out[0].result, out[0].address, out[0].seconds), ("block", Step::S1.expected(), Some(DRILL), Some(900)));
    assert_eq!(a.nft.elements, vec![(DRILL, 900)]);
    // c1: the second source while the first is in force.
    let out = a.spool_and_run("drill-01-c1", &sign(Step::C1, SECOND, T0 + 10), T0 + 11);
    assert_eq!((out[0].result, out[0].address), (Step::C1.expected(), Some(SECOND)));
    // The kernel ends the first block; c2: the drill source again the same UTC day.
    a.nft.elements.clear();
    let out = a.spool_and_run("drill-01-c2", &sign(Step::C2, DRILL, T0 + 20), T0 + 21);
    assert_eq!((out[0].result, out[0].address), (Step::C2.expected(), Some(DRILL)));
    // s2: the refused source is refused with the compiled reason and never reaches the set.
    let out = a.spool_and_run("drill-01-s2", &sign(Step::S2, REFUSED, T0 + 30), T0 + 31);
    assert_eq!((out[0].result, out[0].address), ("address_shared_space", Some(REFUSED)));
    assert!(a.nft.elements.is_empty());
    // A line replayed into the spool is refused by the burned single-use id.
    let line = sign(Step::S4, DRILL, T0 + 40);
    a.nft.elements.clear();
    let _ = a.spool_and_run("drill-01-s4", &line, T0 + 41);
    let out = a.spool_and_run("drill-01-s4", &line, T0 + 42);
    assert_eq!(out[0].result, "manifest_replayed");
    // An expired line is refused.
    let out = a.spool_and_run("drill-01-s4", &sign(Step::S4, DRILL, T0 + 50), T0 + 50 + 60);
    assert_eq!(out[0].result, "standing_expired_or_early");
    // No script named anything but our table.
    for s in &a.nft.scripts {
        for l in s.lines() {
            assert!(l.contains(" inet spudguard_block"), "{l}");
        }
    }
}

#[test]
fn a_machine_that_does_not_pin_the_drill_key_refuses_every_drill_line() {
    let p = profile();
    let k = key();
    let production = DrillKey::from_seed("auto-1", &[3u8; 32]).unwrap();
    let mut a = Applier::new(ring_of(&production));
    let out = a.spool_and_run("drill-01-s1", &sign_step(&p, &k, &req(Step::S1, DRILL, T0)).unwrap().line, T0 + 1);
    assert_eq!((out[0].result, out[0].address), ("unknown_key", None));
    assert!(a.nft.elements.is_empty() && !a.nft.present);
}

// ---- Files ----

#[test]
fn files_are_read_and_written_with_custody() {
    let me = nix::unistd::geteuid().as_raw();
    let d = private_dir();
    let key = d.path().join("drill.key");
    write_new_file(&key, b"secret\n", me, 0o600).unwrap();
    assert_eq!(read_owned_file(&key, me, FileMode::Private, 64).unwrap(), b"secret\n");
    // Never replaces a file.
    assert_eq!(write_new_file(&key, b"x", me, 0o600).unwrap_err().code(), "file_exists_or_unwritable");
    // Too large, wrong owner, wrong mode, a symlink, a second link.
    assert_eq!(read_owned_file(&key, me, FileMode::Private, 3).unwrap_err().code(), "file_too_large");
    assert_eq!(read_owned_file(&key, me + 1, FileMode::Private, 64).unwrap_err().code(), "file_custody");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(read_owned_file(&key, me, FileMode::Private, 64).unwrap_err().code(), "file_custody");
    read_owned_file(&key, me, FileMode::NotWritableByOthers, 64).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o620)).unwrap();
    assert_eq!(read_owned_file(&key, me, FileMode::NotWritableByOthers, 64).unwrap_err().code(), "file_custody");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = d.path().join("link");
    std::os::unix::fs::symlink(&key, &link).unwrap();
    assert_eq!(read_owned_file(&link, me, FileMode::Private, 64).unwrap_err().code(), "file_unreadable");
    let hard = d.path().join("hard");
    std::fs::hard_link(&key, &hard).unwrap();
    assert_eq!(read_owned_file(&key, me, FileMode::Private, 64).unwrap_err().code(), "file_custody");
    // Only into a private directory of the caller's.
    let open = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o755)).tempdir().unwrap();
    assert_eq!(write_new_file(&open.path().join("k"), b"x", me, 0o600).unwrap_err().code(), "dir_custody");
    assert!(!open.path().join("k").exists());
}
