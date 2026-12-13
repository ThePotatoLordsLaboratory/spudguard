//! The opt-in correlation of an intrusion's steps on one machine: what fires, what never does,
//! and that neither a flood nor a wrong clock hides it. Synthetic records only.
#![forbid(unsafe_code)]
use proptest::prelude::*;
use spud_detect::chain::*;
use spud_detect::{Error, Id, Level, RULE_COUNT, RULES, baseline_rules};

use ChainContext as Ctx;
use ChainSignal as Sig;
use IdentityConfidence::{ClaimedOnly, Corroborated, Verified};
use PersistencePath as Path;

const T: u64 = 1_800_000_000;
const ALL: &str = "sg-chain-auth-exec-persist-v1";
const PRIV: &str = "sg-chain-priv-persist-v1";
const ADMIN: &str = "sg-chain-new-admin-path-v1";
const KEYS: Sig = Sig::Persistence(Path::AuthorizedKeys);
const UNIT: Sig = Sig::Persistence(Path::SystemdUnit);
const OBJECT: Id = Id([7; 16]);

fn input<'a>(evidence_id: &'a str, signal: Sig) -> ChainInput<'a> {
    ChainInput { evidence_id, signal, identity: Verified, context: Ctx::Unexplained, object: None }
}
/// The correlator on one machine, every record with an id of its own.
#[derive(Default)]
struct Lab {
    chain: ChainCorrelator,
    found: Vec<ChainFinding>,
    next: u32,
}
impl Lab {
    fn new() -> Self {
        Self::default()
    }
    fn put(&mut self, asset: &str, i: ChainInput<'_>, at: u64) -> &mut Self {
        let id = format!("ev-{}", self.next);
        self.next += 1;
        let i = ChainInput { evidence_id: &id, ..i };
        self.found.extend(self.chain.observe(asset, &i, T + at, T + at).unwrap());
        self
    }
    fn on(&mut self, asset: &str, signal: Sig, at: u64) -> &mut Self {
        self.put(asset, input("", signal), at)
    }
    fn see(&mut self, signal: Sig, at: u64) -> &mut Self {
        self.on("web-1", signal, at)
    }
    fn with(&mut self, signal: Sig, context: Ctx<'_>, at: u64) -> &mut Self {
        self.put("web-1", ChainInput { context, ..input("", signal) }, at)
    }
    fn codes(&self) -> Vec<&'static str> {
        self.found.iter().map(|f| f.code).collect()
    }
}
fn receipt(path: Path) -> ChangeReceipt<'static> {
    ChangeReceipt {
        asset: "web-1",
        path,
        object: OBJECT,
        valid_from: T,
        valid_until: T + 3600,
        signature_verified: true,
    }
}

// --- what fires ------------------------------------------------------------------------------

#[test]
fn three_steps_on_one_machine() {
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0).see(Sig::ServiceToShell, 600);
    assert!(lab.found.is_empty());
    lab.see(KEYS, CHAIN_SECONDS);
    assert_eq!(lab.codes(), [ALL]);
    let f = &lab.found[0];
    assert_eq!((f.rule, f.level, f.path), (ChainRule::AuthExecPersist, Level::High, Path::AuthorizedKeys));
    assert_eq!((f.asset.as_str(), f.authority, f.identity_confidence), ("web-1", Authority::None, Verified));
    assert_eq!(f.evidence_ids, ["ev-0", "ev-1", "ev-2"]);
    assert_eq!((f.first_seconds, f.last_seconds), (T, T + CHAIN_SECONDS));
    let signals: Vec<_> = f.links.iter().map(|l| (l.signal, l.identity_confidence, l.seconds - T)).collect();
    assert_eq!(
        signals,
        [("auth_anomaly", Verified, 0), ("service_to_shell", Verified, 600), ("authorized_keys", Verified, 1800)]
    );
    assert_eq!(f.limitations, [limitation::JOINED_BY_TIME]);
    let text = serde_json::to_value(f).unwrap();
    assert_eq!((&text["authority"], &text["level"]), (&"none".into(), &"high".into()));
    assert_eq!(text["links"][0]["identity_confidence"], "verified");
}

#[test]
fn every_path_completes_the_chain_and_the_window_is_exact() {
    for path in PERSISTENCE_PATHS {
        for (auth, exec) in [(Sig::AuthAnomaly, Sig::SuspiciousExec), (Sig::PrivilegeEscalation, Sig::ServiceToShell)] {
            let mut lab = Lab::new();
            lab.see(auth, 0).see(exec, 1).see(Sig::Persistence(path), CHAIN_SECONDS);
            assert_eq!(lab.codes(), [ALL], "{path:?} {auth:?}");
            let mut lab = Lab::new();
            lab.see(auth, 0).see(exec, 1).see(Sig::Persistence(path), CHAIN_SECONDS + 1);
            assert!(lab.found.is_empty(), "{path:?} {auth:?}");
        }
    }
    let groups = ["authorized_keys", "systemd", "sudoers", "cron", "pam", "loader", "ssh", "account"];
    assert_eq!(groups.map(|g| Path::from_fim_group(g).unwrap()), PERSISTENCE_PATHS);
    assert_eq!(Path::from_fim_group("custom"), None);
}

#[test]
fn a_web_shell_before_the_gain_of_privilege_is_the_same_chain() {
    let mut lab = Lab::new();
    lab.see(Sig::ServiceToShell, 0).see(Sig::PrivilegeEscalation, 60).see(UNIT, 120);
    assert_eq!(lab.codes(), [ALL]);
    assert_eq!(lab.found[0].limitations, [limitation::JOINED_BY_TIME]);
}

#[test]
fn the_change_is_not_the_first_step() {
    let mut lab = Lab::new();
    lab.see(KEYS, 0).see(Sig::AuthAnomaly, REORDER_SECONDS + 1).see(Sig::ServiceToShell, 60);
    assert!(lab.found.is_empty());
    // Records of different sources may be a little out of order, and the finding says so.
    let mut lab = Lab::new();
    lab.see(KEYS, 0).see(Sig::AuthAnomaly, REORDER_SECONDS).see(Sig::ServiceToShell, 60);
    assert_eq!(lab.codes(), [ALL]);
    assert_eq!(lab.found[0].limitations, [limitation::JOINED_BY_TIME, limitation::ORDER_UNCLEAR]);
}

#[test]
fn privilege_then_a_critical_change() {
    for path in PERSISTENCE_PATHS {
        let mut lab = Lab::new();
        lab.see(Sig::PrivilegeEscalation, 0).see(Sig::Persistence(path), PRIVILEGE_SECONDS);
        let want: &[&str] = if path.critical() { &[PRIV] } else { &[] };
        assert_eq!(lab.codes(), want, "{path:?}");
    }
    let mut lab = Lab::new();
    lab.see(Sig::PrivilegeEscalation, 0).see(KEYS, PRIVILEGE_SECONDS + 1);
    assert!(lab.found.is_empty());
    assert_eq!((ChainRule::PrivilegePersist.level(), ChainRule::NewAdminPath.level()), (Level::High, Level::Medium));
}

#[test]
fn a_burst_of_refusals_then_a_critical_change() {
    let sudoers = Sig::Persistence(Path::Sudoers);
    let mut lab = Lab::new();
    lab.see(Sig::PrivilegeDenied, 0).see(Sig::PrivilegeDenied, 90).see(Sig::PrivilegeDenied, DENIED_BURST_SECONDS);
    lab.see(sudoers, 300);
    assert_eq!(lab.codes(), [PRIV]);
    assert_eq!(lab.found[0].evidence_ids, ["ev-0", "ev-1", "ev-2", "ev-3"]);
    assert!(lab.found[0].evidence_ids.len() <= MAX_EVIDENCE);
    // Two, or three spread over a day's work, are a person mistyping.
    for times in [&[0, 1][..], &[0, 90, DENIED_BURST_SECONDS + 1]] {
        let mut lab = Lab::new();
        for t in times {
            lab.see(Sig::PrivilegeDenied, *t);
        }
        lab.see(sudoers, 300);
        assert!(lab.found.is_empty(), "{times:?}");
    }
    // One refusal shipped three times is one refusal.
    let mut chain = ChainCorrelator::new();
    for _ in 0..3 {
        assert!(chain.observe("web-1", &input("denial", Sig::PrivilegeDenied), T, T).unwrap().is_empty());
    }
    assert!(chain.observe("web-1", &input("change", sudoers), T + 1, T + 1).unwrap().is_empty());
    assert_eq!(chain.counters.duplicates, 2);
}

#[test]
fn a_new_administrative_path() {
    let mut lab = Lab::new();
    lab.put("web-1", ChainInput { identity: Corroborated, ..input("", Sig::NewAdminEntry) }, 0);
    lab.see(Sig::PrivilegeTool, 30).see(UNIT, 60);
    assert_eq!(lab.codes(), [ADMIN]);
    let f = &lab.found[0];
    assert_eq!((f.level, f.identity_confidence), (Level::Medium, Corroborated));
    // Every link carries its own.
    assert_eq!(f.links.iter().map(|l| l.identity_confidence).collect::<Vec<_>>(), [Corroborated, Verified, Verified]);
    assert_eq!(f.limitations, [limitation::JOINED_BY_TIME, limitation::IDENTITY_CORROBORATED]);
    // A login whose identity is only claimed stays context, and the order matters.
    let mut lab = Lab::new();
    lab.put("web-1", ChainInput { identity: ClaimedOnly, ..input("", Sig::NewAdminEntry) }, 0);
    lab.see(Sig::PrivilegeTool, 30).see(UNIT, 60);
    lab.on("web-2", Sig::PrivilegeTool, 0).on("web-2", Sig::NewAdminEntry, 60).on("web-2", UNIT, 120);
    // A path that is no way in for an administrator.
    lab.on("web-3", Sig::NewAdminEntry, 0).on("web-3", Sig::PrivilegeTool, 1);
    lab.on("web-3", Sig::Persistence(Path::Cron), 2);
    assert!(lab.found.is_empty());
}

#[test]
fn one_change_is_one_finding_of_the_most_serious_rule() {
    let mut lab = Lab::new();
    lab.see(Sig::NewAdminEntry, 0).see(Sig::AuthAnomaly, 1).see(Sig::PrivilegeEscalation, 2);
    lab.see(Sig::SuspiciousExec, 3).see(KEYS, 4);
    assert_eq!(lab.codes(), [ALL]);
}

#[test]
fn identity_is_the_weakest_link_and_the_surest_records_are_chosen() {
    let mut lab = Lab::new();
    lab.put("web-1", ChainInput { identity: ClaimedOnly, ..input("", Sig::AuthAnomaly) }, 0);
    lab.see(Sig::ServiceToShell, 10).see(KEYS, 20);
    assert_eq!(lab.found[0].identity_confidence, ClaimedOnly);
    assert!(lab.found[0].limitations.contains(&limitation::IDENTITY_CLAIMED));
    // A claimed finding's cooldown does not silence a verified one.
    lab.see(Sig::AuthAnomaly, 30);
    assert_eq!(lab.codes(), [ALL, ALL]);
    assert_eq!(lab.found[1].identity_confidence, Verified);
}

// --- what never fires ------------------------------------------------------------------------

#[test]
fn single_steps_and_novelty_never_fire() {
    let singles = [
        Sig::AuthAnomaly,
        Sig::PrivilegeEscalation,
        Sig::PrivilegeDenied,
        Sig::NewAdminEntry,
        Sig::PrivilegeTool,
        Sig::ServiceToShell,
        Sig::SuspiciousExec,
        Sig::NovelExec,
        KEYS,
        UNIT,
    ];
    for signal in singles {
        let mut lab = Lab::new();
        for n in 0..50 {
            lab.see(signal, n);
        }
        assert!(lab.found.is_empty(), "{signal:?}");
    }
    // Something new at every step, and nothing more than new.
    let mut lab = Lab::new();
    lab.see(Sig::NewAdminEntry, 0).see(Sig::NovelExec, 1).see(KEYS, 2).see(UNIT, 3);
    assert!(lab.found.is_empty());
    assert_eq!(lab.chain.counters.context_only, 1);
    // Two steps of the three.
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0).see(Sig::ServiceToShell, 1).on("web-2", Sig::AuthAnomaly, 0).on("web-2", KEYS, 1);
    lab.on("web-3", Sig::ServiceToShell, 0).on("web-3", KEYS, 1);
    assert!(lab.found.is_empty());
}

#[test]
fn steps_on_different_machines_are_not_a_chain() {
    let mut lab = Lab::new();
    lab.on("a", Sig::AuthAnomaly, 0).on("b", Sig::ServiceToShell, 1).on("c", KEYS, 2);
    assert!(lab.found.is_empty());
}

#[test]
fn one_record_is_not_several_steps() {
    let mut chain = ChainCorrelator::new();
    for signal in [Sig::AuthAnomaly, Sig::ServiceToShell, Sig::PrivilegeEscalation, KEYS] {
        assert!(chain.observe("web-1", &input("same", signal), T, T).unwrap().is_empty());
    }
    // Nor is the same record again.
    assert!(chain.observe("web-1", &input("same", KEYS), T, T).unwrap().is_empty());
    assert_eq!(chain.counters.duplicates, 1);
}

#[test]
fn a_package_upgrade_is_quiet() {
    // Unattended upgrade: maintainer scripts, units and cron files, an administrator at work.
    let mut lab = Lab::new();
    lab.see(Sig::NewAdminEntry, 0).see(Sig::PrivilegeTool, 1).see(Sig::AuthAnomaly, 2).see(Sig::ServiceToShell, 3);
    for (n, path) in [Path::SystemdUnit, Path::Cron, Path::SystemdUnit].into_iter().enumerate() {
        lab.with(Sig::Persistence(path), Ctx::DeclaredPackageUpgrade, 10 + n as u64);
    }
    assert!(lab.found.is_empty());
    assert_eq!(lab.chain.counters.explained, 3);
}

#[test]
fn the_package_manager_running_nearby_explains_nothing() {
    // Not even a unit.
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0).see(Sig::ServiceToShell, 1).with(UNIT, Ctx::PackageNearby, 2);
    lab.on("web-2", Sig::NewAdminEntry, 0).on("web-2", Sig::PrivilegeTool, 1);
    lab.put("web-2", ChainInput { context: Ctx::PackageNearby, ..input("", UNIT) }, 2);
    assert_eq!(lab.codes(), [ALL, ADMIN]);
    assert!(lab.found.iter().all(|f| f.limitations.contains(&limitation::PACKAGE_ACTIVITY)));
    // And a declared upgrade explains no critical path, under any of the rules.
    for path in PERSISTENCE_PATHS.into_iter().filter(|p| p.critical()) {
        for context in [Ctx::PackageNearby, Ctx::DeclaredPackageUpgrade] {
            let change = Sig::Persistence(path);
            let mut lab = Lab::new();
            lab.see(Sig::AuthAnomaly, 0).see(Sig::ServiceToShell, 1).with(change, context, 2);
            assert_eq!(lab.codes(), [ALL], "{path:?}");
            assert!(lab.found[0].limitations.contains(&limitation::PACKAGE_ACTIVITY));
            let mut lab = Lab::new();
            lab.see(Sig::PrivilegeEscalation, 0).with(change, context, 2);
            assert_eq!(lab.codes(), [PRIV], "{path:?}");
        }
    }
    let mut lab = Lab::new();
    lab.see(Sig::NewAdminEntry, 0).see(Sig::PrivilegeTool, 1).with(KEYS, Ctx::DeclaredPackageUpgrade, 2);
    assert_eq!(lab.codes(), [ADMIN]);
}

#[test]
fn a_matching_receipt_explains_exactly_its_change() {
    let put = |lab: &mut Lab, r: ChangeReceipt<'static>, identity, at| {
        let signal = Sig::Persistence(Path::Sudoers);
        let i = ChainInput { context: Ctx::Receipt(r), identity, object: Some(OBJECT), ..input("", signal) };
        lab.put("web-1", i, at);
    };
    let good = receipt(Path::Sudoers);
    let lead = |lab: &mut Lab| {
        lab.see(Sig::NewAdminEntry, 0).see(Sig::PrivilegeTool, 1).see(Sig::PrivilegeEscalation, 2);
    };
    let mut lab = Lab::new();
    lead(&mut lab);
    put(&mut lab, good, Verified, 10);
    assert!(lab.found.is_empty());
    // Forged, stale, blanket, or another's: the change stays unexplained, and the finding says so.
    let wrong = [
        ChangeReceipt { signature_verified: false, ..good },
        ChangeReceipt { asset: "web-2", ..good },
        ChangeReceipt { path: Path::SshConfig, ..good },
        ChangeReceipt { object: Id([8; 16]), ..good },
        ChangeReceipt { valid_from: T + 11, ..good },
        ChangeReceipt { valid_until: T + 9, ..good },
        ChangeReceipt { valid_until: T, valid_from: T + 3600, ..good },
        ChangeReceipt { valid_until: T + MAX_RECEIPT_SECONDS + 1, ..good },
    ];
    for r in wrong {
        let mut lab = Lab::new();
        lead(&mut lab);
        put(&mut lab, r, Verified, 10);
        assert_eq!(lab.codes(), [PRIV], "{r:?}");
        assert!(lab.found[0].limitations.contains(&limitation::RECEIPT_UNMATCHED));
    }
    let mut lab = Lab::new();
    lead(&mut lab);
    put(&mut lab, good, ClaimedOnly, 10);
    assert_eq!(lab.codes(), [PRIV]);
    assert!(lab.found[0].limitations.contains(&limitation::CONTEXT_UNVERIFIED));
    // It does not explain the login and the process before a critical change.
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0).see(Sig::ServiceToShell, 1);
    put(&mut lab, good, Verified, 10);
    assert_eq!(lab.codes(), [ALL]);
    assert!(lab.found[0].limitations.contains(&limitation::RECEIPT_PRESENT));
    // A unit it explains altogether.
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0).see(Sig::ServiceToShell, 1);
    let context = Ctx::Receipt(receipt(Path::SystemdUnit));
    lab.put("web-1", ChainInput { context, object: Some(OBJECT), ..input("", UNIT) }, 2);
    assert!(lab.found.is_empty());
}

#[test]
fn a_receipt_on_a_record_that_is_no_change_explains_nothing() {
    let mut lab = Lab::new();
    for (n, signal) in [Sig::AuthAnomaly, Sig::ServiceToShell].into_iter().enumerate() {
        let context = Ctx::Receipt(receipt(Path::AuthorizedKeys));
        lab.put("web-1", ChainInput { context, object: Some(OBJECT), ..input("", signal) }, n as u64);
    }
    lab.see(KEYS, 5);
    assert_eq!(lab.codes(), [ALL]);
}

#[test]
fn approved_backups_and_downloads_are_quiet() {
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0);
    lab.with(Sig::PrivilegeTool, Ctx::ApprovedBackup, 1).with(Sig::ServiceToShell, Ctx::ApprovedBackup, 2);
    lab.with(Sig::SuspiciousExec, Ctx::ApprovedBackup, 3).with(Sig::SuspiciousExec, Ctx::RoutineDownload, 4);
    lab.see(Sig::Persistence(Path::Cron), 5).see(Sig::NewAdminEntry, 6).see(UNIT, 7);
    assert!(lab.found.is_empty());
    assert_eq!(lab.chain.counters.explained, 4);
    // The intruder's own process among them still completes the chain.
    lab.see(Sig::ServiceToShell, 8);
    assert!(lab.codes().contains(&ALL));
}

#[test]
fn an_approval_that_does_not_fit_quiets_nothing() {
    for (signal, context, identity) in [
        // A service that starts a shell is no download, and a backup explains no change or login.
        (Sig::ServiceToShell, Ctx::RoutineDownload, Verified),
        // The record only says it is the backup.
        (Sig::SuspiciousExec, Ctx::ApprovedBackup, ClaimedOnly),
        (Sig::SuspiciousExec, Ctx::ApprovedBackup, Corroborated),
        (Sig::SuspiciousExec, Ctx::RoutineDownload, ClaimedOnly),
        (Sig::ServiceToShell, Ctx::DeclaredPackageUpgrade, Verified),
    ] {
        let mut lab = Lab::new();
        lab.with(Sig::AuthAnomaly, Ctx::ApprovedBackup, 0);
        lab.put("web-1", ChainInput { context, identity, ..input("", signal) }, 1);
        lab.with(KEYS, Ctx::ApprovedBackup, 2);
        assert_eq!(lab.codes(), [ALL], "{signal:?} {context:?} {identity:?}");
    }
    // A declared upgrade only a record claims.
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0).see(Sig::ServiceToShell, 1);
    let context = Ctx::DeclaredPackageUpgrade;
    lab.put("web-1", ChainInput { context, identity: ClaimedOnly, ..input("", UNIT) }, 2);
    assert_eq!(lab.codes(), [ALL]);
    assert!(lab.found[0].limitations.contains(&limitation::CONTEXT_UNVERIFIED));
}

// --- cooldown and limits ---------------------------------------------------------------------

#[test]
fn the_cooldown_is_per_machine_and_path() {
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0).see(Sig::ServiceToShell, 1).see(KEYS, 2);
    for n in 0..20 {
        lab.see(Sig::AuthAnomaly, 10 + n).see(Sig::ServiceToShell, 10 + n).see(KEYS, 10 + n);
    }
    assert_eq!(lab.codes(), [ALL]);
    assert!(lab.chain.counters.cooled_down >= 20);
    // Another critical file, and another machine, are each their own.
    lab.see(Sig::Persistence(Path::LdSoPreload), 40);
    lab.on("web-2", Sig::AuthAnomaly, 40).on("web-2", Sig::ServiceToShell, 41).on("web-2", KEYS, 42);
    assert_eq!(lab.codes(), [ALL; 3]);
    // One that goes on is named again, not silenced for good.
    let late = 2 + COOLDOWN_SECONDS;
    lab.see(Sig::AuthAnomaly, late - 2).see(Sig::ServiceToShell, late - 1);
    lab.found.clear();
    lab.see(KEYS, late);
    assert_eq!(lab.codes(), [ALL]);
}

#[test]
fn findings_are_limited_and_one_held_back_starts_no_cooldown() {
    let mut lab = Lab::new();
    let lead = |lab: &mut Lab, n: u32| {
        let asset = format!("m-{n}");
        lab.on(&asset, Sig::AuthAnomaly, 0).on(&asset, Sig::ServiceToShell, 0).on(&asset, KEYS, 0);
    };
    (0..FINDINGS_PER_MINUTE + 4).for_each(|n| lead(&mut lab, n));
    assert_eq!(lab.found.len(), FINDINGS_PER_MINUTE as usize);
    assert_eq!(lab.chain.counters.rate_limited, 4);
    lab.found.clear();
    // Another rule has its own limit; the one held back is named in the next minute.
    lab.on("other", Sig::PrivilegeEscalation, 1).on("other", KEYS, 2);
    assert_eq!(lab.codes(), [PRIV]);
    lab.on(&format!("m-{}", FINDINGS_PER_MINUTE + 3), KEYS, 61);
    assert_eq!(lab.codes(), [PRIV, ALL]);
}

// --- floods ----------------------------------------------------------------------------------

/// Ten thousand machines that only claim to be, each with a whole chain of its own.
#[test]
fn ten_thousand_forged_machines_hide_nothing_and_stay_within_the_bound() {
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0);
    for n in 0..10_000u32 {
        let asset = format!("forged-{n}");
        for signal in [Sig::AuthAnomaly, Sig::ServiceToShell, KEYS] {
            let id = format!("f-{n}-{}", signal.code());
            let i = ChainInput { identity: ClaimedOnly, ..input(&id, signal) };
            let at = T + u64::from(n / 100);
            lab.found.extend(lab.chain.observe(&asset, &i, at, at).unwrap());
        }
        if n == 5_000 {
            lab.see(Sig::ServiceToShell, 50);
        }
        assert!(lab.chain.machine_len() <= MAX_MACHINES && lab.chain.cooldown_len() <= MAX_COOLDOWNS);
    }
    lab.see(KEYS, 100);
    let real: Vec<_> = lab.found.iter().filter(|f| f.asset == "web-1").collect();
    assert_eq!(real.len(), 1);
    assert_eq!((real[0].code, real[0].identity_confidence), (ALL, Verified));
    assert!(lab.found.len() <= 1 + 2 * FINDINGS_PER_MINUTE as usize);
    assert!(lab.chain.counters.machine_evictions > 9_000 && lab.chain.counters.rate_limited > 9_000);
    assert!(lab.chain.state_bytes() <= STATE_BYTES, "{}", lab.chain.state_bytes());
    const { assert!(STATE_BYTES < 512 * 1024) };
}

/// The same from machines that look as real as the real one: a machine further on is kept.
#[test]
fn ten_thousand_verified_machines_do_not_push_out_one_further_on() {
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0).see(Sig::ServiceToShell, 1);
    for n in 0..10_000u32 {
        lab.on(&format!("noise-{n}"), Sig::AuthAnomaly, 2);
    }
    lab.see(KEYS, 3);
    assert_eq!(lab.codes(), [ALL]);
    // A claimed machine is not taken in when all held are better, and is counted.
    let i = ChainInput { identity: ClaimedOnly, ..input("f", Sig::AuthAnomaly) };
    lab.chain.observe("forged", &i, T + 3, T + 3).unwrap();
    assert_eq!((lab.chain.counters.machines_refused, lab.chain.machine_len()), (1, MAX_MACHINES));
    // Once they have been quiet for a window they hold no places.
    let later = T + 4 + CHAIN_SECONDS;
    lab.chain.observe("forged", &i, later, later).unwrap();
    assert_eq!(lab.chain.counters.machines_refused, 1);
}

#[test]
fn the_largest_state_is_within_the_stated_bytes() {
    let mut chain = ChainCorrelator::new();
    let mut n = 0u32;
    for m in 0..MAX_MACHINES {
        let asset = format!("{m:0128}");
        for _ in 0..3 {
            for signal in [
                Sig::AuthAnomaly,
                Sig::PrivilegeEscalation,
                Sig::PrivilegeDenied,
                Sig::NewAdminEntry,
                Sig::PrivilegeTool,
                Sig::SuspiciousExec,
            ]
            .into_iter()
            .chain(PERSISTENCE_PATHS.map(Sig::Persistence))
            .chain([Sig::ServiceToShell])
            {
                let id = format!("{n:0>w$}", w = MAX_EVIDENCE_ID_BYTES);
                n += 1;
                // A minute for every record, so that the findings fill the cooldowns too.
                let at = T + u64::from(n);
                chain.observe(&asset, &input(&id, signal), at, at).unwrap();
            }
        }
    }
    assert_eq!((chain.machine_len(), chain.cooldown_len()), (MAX_MACHINES, MAX_COOLDOWNS));
    assert!(chain.state_bytes() <= STATE_BYTES, "{} > {STATE_BYTES}", chain.state_bytes());
    // Really at the bound, so the bound is a fact and not a guess.
    assert!(chain.state_bytes() * 10 > STATE_BYTES * 8, "{} of {STATE_BYTES}", chain.state_bytes());
    println!("state_bytes={} STATE_BYTES={STATE_BYTES}", chain.state_bytes());
}

/// A flood of one kind of step, however cheap to cause, does not push out another kind, and
/// neither routine changes nor claimed records push out a critical or a verified one.
#[test]
fn a_flood_on_the_machine_itself_hides_nothing() {
    let mut lab = Lab::new();
    lab.see(Sig::PrivilegeEscalation, 0).see(KEYS, PRIVILEGE_SECONDS + 1);
    for n in 0..200 {
        lab.see(Sig::AuthAnomaly, 910).see(Sig::PrivilegeDenied, 910).see(Sig::PrivilegeTool, 910);
        lab.see(Sig::Persistence(Path::Cron), 910).see(UNIT, 910);
        let fake = ChainInput { identity: ClaimedOnly, ..input("", Sig::PrivilegeEscalation) };
        lab.put("web-1", fake, 911 + n % 2);
    }
    lab.found.clear();
    lab.see(Sig::ServiceToShell, 920);
    let keys: Vec<_> = lab.found.iter().filter(|f| f.path == Path::AuthorizedKeys).collect();
    assert_eq!(keys.len(), 1);
    assert_eq!((keys[0].code, keys[0].identity_confidence), (ALL, Verified));
    assert!(lab.chain.counters.link_evictions > 0);
}

// --- clocks, order, bad input ----------------------------------------------------------------

#[test]
fn every_order_of_arrival_gives_the_same_chain() {
    let steps = [(Sig::AuthAnomaly, 0), (Sig::ServiceToShell, 300), (KEYS, 600)];
    for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        let mut chain = ChainCorrelator::new();
        let mut found = Vec::new();
        for i in order {
            let (signal, at) = steps[i];
            found.extend(chain.observe("web-1", &input(signal.code(), signal), T + at, T + 700).unwrap());
        }
        assert_eq!(found.len(), 1, "{order:?}");
        assert_eq!(found[0].evidence_ids, ["auth_anomaly", "service_to_shell", "authorized_keys"]);
        assert_eq!((found[0].first_seconds, found[0].last_seconds), (T, T + 600));
        // A replay of it all changes nothing.
        for (signal, at) in steps {
            let again = chain.observe("web-1", &input(signal.code(), signal), T + at, T + 900).unwrap();
            assert!(again.is_empty());
        }
        assert_eq!(chain.counters.duplicates, 3);
    }
}

#[test]
fn old_records_delivered_late_are_judged_by_their_own_time() {
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0).see(Sig::ServiceToShell, 1);
    // Yesterday's backlog, read now: no part of today's steps, and it pushes none of them out.
    for n in 0..50 {
        for signal in [Sig::AuthAnomaly, Sig::ServiceToShell, UNIT] {
            let id = format!("old-{n}-{}", signal.code());
            // Each kind a day apart from the others.
            let at = T - 86_400 * (1 + signal.code().len() as u64) + n;
            assert!(lab.chain.observe("web-1", &input(&id, signal), at, T + 2).unwrap().is_empty());
        }
    }
    lab.see(KEYS, 3);
    assert_eq!(lab.codes(), [ALL]);
    assert_eq!(lab.found[0].evidence_ids[..2], ["ev-0", "ev-1"]);
}

#[test]
fn a_record_from_the_future_is_judged_now() {
    let mut chain = ChainCorrelator::new();
    for (n, signal) in [Sig::AuthAnomaly, Sig::ServiceToShell].into_iter().enumerate() {
        assert!(chain.observe("web-1", &input(&format!("e{n}"), signal), u64::MAX, T + n as u64).unwrap().is_empty());
    }
    let found = chain.observe("web-1", &input("e2", KEYS), T + 2, T + 2).unwrap();
    assert_eq!((found[0].first_seconds, found[0].last_seconds), (T, T + 2));
    assert!(found[0].limitations.contains(&limitation::TIME_CLAMPED));
}

#[test]
fn the_managers_clock_going_wrong_loses_no_chain() {
    // Back by up to an hour: the records' own times stand.
    let mut chain = ChainCorrelator::new();
    chain.observe("web-1", &input("a", Sig::AuthAnomaly), T, T).unwrap();
    chain.observe("web-1", &input("b", Sig::ServiceToShell), T + 1, T + 1 - CLOCK_STEP_SECONDS).unwrap();
    let found = chain.observe("web-1", &input("c", KEYS), T + 2, T + 2 - CLOCK_STEP_SECONDS + 5).unwrap();
    assert_eq!(found.len(), 1);
    // Wildly wrong for one record in either direction: what was held is still held.
    for wrong in [0, 1, T - 10 * CLOCK_STEP_SECONDS, T + 1_000_000, i64::MAX as u64] {
        let mut chain = ChainCorrelator::new();
        chain.observe("web-1", &input("a", Sig::AuthAnomaly), T, T).unwrap();
        chain.observe("web-1", &input("b", Sig::ServiceToShell), T + 1, T + 1).unwrap();
        chain.observe("web-2", &input("x", Sig::AuthAnomaly), T + 1, wrong).unwrap();
        chain.observe("web-1", &input("y", Sig::PrivilegeTool), T + 1, wrong).unwrap();
        let found = chain.observe("web-1", &input("c", KEYS), T + 2, T + 2).unwrap();
        assert_eq!(found.len(), 1, "{wrong}");
        // And the limit of findings a minute does not stay shut.
        for n in 0..40 {
            let (asset, at) = (format!("m{n}"), T + 100 + 60 * n);
            chain.observe(&asset, &input("p", Sig::PrivilegeEscalation), at, at).unwrap();
            assert_eq!(chain.observe(&asset, &input("q", KEYS), at, at).unwrap().len(), 1);
        }
    }
}

/// The manager's clock ran far ahead and was set right: the steps of the time ahead give way to
/// those of now, instead of keeping every new one out until the clock has caught up.
#[test]
fn the_managers_clock_set_back_does_not_blind_the_rules() {
    let mut lab = Lab::new();
    for _ in 0..8 {
        for signal in [Sig::AuthAnomaly, Sig::ServiceToShell, Sig::PrivilegeTool] {
            lab.see(signal, 10 * CLOCK_STEP_SECONDS);
        }
    }
    lab.see(Sig::ServiceToShell, 0).see(Sig::AuthAnomaly, 1).see(KEYS, 2);
    assert_eq!(lab.codes(), [ALL]);
}

/// The same with the cooldowns full of the time ahead: they make room, and not the ones of now,
/// which would be the oldest and so be lost again each time another machine has a finding.
#[test]
fn the_managers_clock_set_back_does_not_lose_the_cooldowns_of_now() {
    const AHEAD: u64 = T + 10 * CLOCK_STEP_SECONDS;
    let mut saved = serde_json::to_value(ChainCorrelator::new().snapshot()).unwrap();
    saved["cooldowns"] = (0..MAX_COOLDOWNS).map(|i| serde_json::json!([format!("{i:032x}"), AHEAD])).collect();
    let mut lab = Lab::new();
    lab.chain.restore(&serde_json::from_value(saved).unwrap(), AHEAD).unwrap();
    for (n, asset) in ["web-1", "web-2", "web-3"].into_iter().enumerate() {
        let at = n as u64 * 10;
        lab.on(asset, Sig::AuthAnomaly, at).on(asset, Sig::ServiceToShell, at + 1).on(asset, KEYS, at + 2);
    }
    assert_eq!(lab.codes(), [ALL; 3]);
    assert_eq!((lab.chain.cooldown_len(), lab.chain.counters.cooldown_evictions), (MAX_COOLDOWNS, 3));
    for asset in ["web-1", "web-2", "web-3"] {
        lab.on(asset, KEYS, 40);
    }
    assert_eq!(lab.codes(), [ALL; 3], "still cooling down");
    assert_eq!(lab.chain.counters.cooled_down, 3);
}

#[test]
fn input_out_of_bounds_is_refused_and_changes_nothing() {
    let mut chain = ChainCorrelator::new();
    let good = input("e", KEYS);
    assert_eq!(chain.observe("", &good, T, T), Err(Error::Boundary));
    assert_eq!(chain.observe(&"a".repeat(129), &good, T, T), Err(Error::Boundary));
    assert_eq!(chain.observe("web-1", &good, T, u64::MAX), Err(Error::Event));
    let long = "x".repeat(MAX_EVIDENCE_ID_BYTES + 1);
    for id in ["", "a b", "../x", "é", "a\n", long.as_str()] {
        assert_eq!(chain.observe("web-1", &input(id, KEYS), T, T), Err(Error::Event), "{id:?}");
    }
    assert_eq!((chain.machine_len(), chain.counters), (0, ChainCounters::default()));
    assert!(chain.observe("web-1", &input(&"x".repeat(MAX_EVIDENCE_ID_BYTES), KEYS), T, T).is_ok());
}

// --- saved state, and the engine beside it -----------------------------------------------------

fn through_text(s: &ChainSnapshot) -> ChainSnapshot {
    serde_json::from_str(&serde_json::to_string(s).unwrap()).unwrap()
}

#[test]
fn a_restart_keeps_the_lead_up_and_the_cooldown() {
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0).see(Sig::ServiceToShell, 1);
    lab.on("web-2", Sig::PrivilegeEscalation, 2).on("web-2", KEYS, 3);
    let saved = through_text(&lab.chain.snapshot());
    assert_eq!(saved, lab.chain.snapshot());
    let mut lab = Lab { next: 10, ..Lab::new() };
    lab.chain.restore(&saved, T + 4).unwrap();
    assert_eq!(lab.chain.snapshot(), saved);
    lab.on("web-2", KEYS, 5).see(KEYS, 6);
    assert_eq!(lab.codes(), [ALL]);
    assert_eq!(lab.found[0].evidence_ids, ["ev-0", "ev-1", "ev-11"]);
    // Only into one that has seen nothing.
    assert_eq!(lab.chain.restore(&saved, T + 7), Err(Error::InvalidLimits));
}

#[test]
fn a_bad_snapshot_is_refused_whole() {
    let mut lab = Lab::new();
    lab.see(Sig::AuthAnomaly, 0).see(Sig::PrivilegeEscalation, 1).see(KEYS, 2);
    let good = serde_json::to_value(lab.chain.snapshot()).unwrap();
    let edit = |change: fn(&mut serde_json::Value)| {
        let mut v = good.clone();
        change(&mut v);
        v
    };
    let repeat = |v: &mut serde_json::Value, n| {
        let one = v[0].clone();
        *v = std::iter::repeat_n(one, n).collect();
    };
    let mut bad = vec![
        edit(|v| v["schema"] = "spudguard.chain-state.v2".into()),
        edit(|v| v["machines"][0]["key"] = "zz".into()),
        edit(|v| v["machines"][0]["key"] = format!("+{}", "1".repeat(31)).into()),
        edit(|v| v["machines"][0]["links"][0]["evidence_id"] = "a b".into()),
        edit(|v| v["machines"][0]["links"][0]["flags"] = 128.into()),
        edit(|v| v["machines"][0]["links"][0]["signal"] = "novel_exec".into()),
        edit(|v| v["cooldowns"][0][0] = "".into()),
    ];
    let mut v = good.clone();
    repeat(&mut v["machines"], 2);
    bad.push(v);
    let mut v = good.clone();
    repeat(&mut v["machines"], MAX_MACHINES + 1);
    bad.push(v);
    let mut v = good.clone();
    repeat(&mut v["cooldowns"], MAX_COOLDOWNS + 1);
    bad.push(v);
    let mut v = good.clone();
    repeat(&mut v["machines"][0]["links"], 5);
    for (n, link) in v["machines"][0]["links"].as_array_mut().unwrap().iter_mut().enumerate() {
        link["evidence_id"] = format!("e{n}").into();
    }
    bad.push(v);
    for v in bad {
        let snapshot: ChainSnapshot = serde_json::from_value(v.clone()).unwrap();
        let mut chain = ChainCorrelator::new();
        assert!(chain.restore(&snapshot, T + 10).is_err(), "{v}");
        assert_eq!((chain.machine_len(), chain.cooldown_len()), (0, 0));
    }
    let mut chain = ChainCorrelator::new();
    chain.restore(&serde_json::from_value(good).unwrap(), T + 10).unwrap();
    assert_eq!(chain.machine_len(), 1);
}

#[test]
fn the_engine_does_not_know_it_exists() {
    assert_eq!((RULES.len(), RULE_COUNT), (8, 8));
    assert_eq!(CHAIN_RULES.map(ChainRule::code), [ALL, PRIV, ADMIN]);
    assert!(RULES.iter().all(|r| !r.code().starts_with("sg-chain-")));
    assert!(baseline_rules().unwrap().iter().all(|r| !format!("{r:?}").contains("sg-chain-")));
    assert_eq!((Authority::None.code(), Authority::default()), ("none", Authority::None));
    for rule in CHAIN_RULES {
        assert!(!rule.label().description.is_empty() && !rule.label().groups.is_empty());
    }
}

fn any_signal() -> impl Strategy<Value = Sig> {
    prop_oneof![
        Just(Sig::AuthAnomaly),
        Just(Sig::PrivilegeEscalation),
        Just(Sig::PrivilegeDenied),
        Just(Sig::NewAdminEntry),
        Just(Sig::PrivilegeTool),
        Just(Sig::ServiceToShell),
        Just(Sig::SuspiciousExec),
        Just(Sig::NovelExec),
        (0..PERSISTENCE_PATHS.len()).prop_map(|i| Sig::Persistence(PERSISTENCE_PATHS[i])),
    ]
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    /// Any records at any times on any clock: no panic, the bounds hold, every finding is of
    /// distinct records, and the saved state loads.
    #[test]
    fn anything_is_bounded_and_deterministic(
        records in proptest::collection::vec(
            (0u8..4, any_signal(), prop_oneof![Just(0), Just(u64::MAX), T..T + 4000], prop_oneof![Just(0), T..T + 4000], 0u8..3, 0u8..5),
            1..300,
        )
    ) {
        let mut twice = [ChainCorrelator::new(), ChainCorrelator::new()];
        for (n, (machine, signal, at, now, identity, context)) in records.into_iter().enumerate() {
            let id = format!("e{n}");
            let identity = [ClaimedOnly, Corroborated, Verified][usize::from(identity)];
            let context = [
                Ctx::Unexplained, Ctx::PackageNearby, Ctx::DeclaredPackageUpgrade, Ctx::ApprovedBackup, Ctx::RoutineDownload,
            ][usize::from(context)];
            let i = ChainInput { identity, context, ..input(&id, signal) };
            let asset = format!("m{machine}");
            let [a, b] = twice.each_mut().map(|c| c.observe(&asset, &i, at, now).unwrap());
            prop_assert_eq!(&a, &b);
            for f in a {
                let mut ids = f.evidence_ids.clone();
                ids.sort();
                ids.dedup();
                prop_assert!(ids.len() == f.links.len() && (2..=MAX_EVIDENCE).contains(&ids.len()));
                prop_assert!(f.last_seconds - f.first_seconds <= CHAIN_SECONDS);
                prop_assert!(f.links.iter().all(|l| l.identity_confidence >= f.identity_confidence));
                prop_assert_eq!(f.authority, Authority::None);
            }
        }
        let [c, _] = twice;
        prop_assert!(c.state_bytes() <= STATE_BYTES);
        let mut fresh = ChainCorrelator::new();
        prop_assert!(fresh.restore(&through_text(&c.snapshot()), 2_000_000_000).is_ok());
        prop_assert_eq!(fresh.machine_len(), c.machine_len());
    }
}
