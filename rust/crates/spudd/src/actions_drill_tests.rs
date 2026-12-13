//! The Stage A3 pipeline drill seen from the action step: absent, nothing exists; present, a
//! recorded shadow would-block for the drill machine becomes one drill line, and every
//! production record (the action ledger, the day counts, the markers, health, the policy and
//! the all-shadow board) is exactly what the same decisions record without it. The drill runs
//! only after the queue transaction commits; a rolled-back one leaves no trace in the drill.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::*;
use crate::block_drill::tests::{self as bd, Fx};
use std::os::unix::fs::PermissionsExt;

const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const T0: i64 = 1_800_000_000;
/// The profile's drill source: routable, outside the site's own networks.
const DRILL: &str = "8.8.4.4";
const LISTS: &str = "[actions]\nown_networks=[\"198.51.100.0/24\"]\ngateways=[]\nname_servers=[]\ntime_sources=[]\n\
    notification_route=[]\nmanagement=[]\napproved_machines=[]\nowner_addresses=[]\n[actions.eligible]\n\
    block_address=[\"002\"]\nrestrict_guest=[\"002\"]\n";

fn at(secs: i64) -> Timestamp {
    Timestamp::from_secs(secs).unwrap()
}

fn site_text(actions: &str, protected: bool) -> String {
    format!(
        "{}\n[feeds.agents]\npath=\"/srv/example/export.jsonl\"\nack=\"/srv/example/ack/consumer-ack.json\"\n\
         cases=\"shadow\"\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\naddress=\"192.0.2.10\"\n\
         protected={protected}\n{actions}",
        crate::site::testing::EXAMPLE_TOML
    )
}

fn drill_section(f: &Fx) -> String {
    let p = &f.paths;
    format!(
        "[actions.block_drill]\nprofile_path=\"{}\"\nnever_path=\"{}\"\nkey_path=\"{}\"\noutbox_dir=\"{}\"\nledger_path=\"{}\"\n",
        p.profile.display(),
        p.never.display(),
        p.key.display(),
        p.outbox.display(),
        p.ledger.display()
    )
}

fn manager(dir: &tempfile::TempDir, actions: &str, protected: bool) -> Manager {
    let state = dir.path().join("shadow-manager-actions");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut manager = Manager::open_shadow_live(&state, spud_detect::Config::default()).unwrap();
    let site = crate::site::SiteConfig::from_toml_str(&site_text(actions, protected)).unwrap();
    open(&mut manager, &site, at(T0)).unwrap();
    // The fixtures are this (unprivileged) account's, not root's (see `Drill::config_uid`).
    if let Some(drill) = manager.actions_slot().lock().unwrap().as_mut().unwrap().drill.as_mut() {
        drill.config_uid = crate::block_drill::tests::drill_uid();
    }
    manager
}

fn event(n: u8, address: &str) -> Map {
    let mut meta = Map::new();
    meta.insert("agent_id_claim".into(), "002".into());
    let mut e = Map::new();
    e.insert("event_id".into(), format!("evt-{}", format!("{n:02x}").repeat(32)).into());
    e.insert("signature_id".into(), "5760".into());
    e.insert("detector_severity".into(), "medium".into());
    e.insert("src_ip".into(), address.into());
    e.insert("observed_at".into(), T0.into());
    e.insert("source_metadata".into(), Value::Object(meta));
    e
}

/// Twenty failures from two accounts in 190 seconds from `address`, ending at T0.
fn storm(address: &str) -> Vec<Login> {
    (0..20)
        .map(|n| Login {
            record: n + 1,
            asset: "002".into(),
            address: address.into(),
            account: Some(if n % 2 == 0 { "user1" } else { "user2" }.into()),
            failure: true,
            observed: (T0 - 190 + n * 10) as f64,
            digest: format!("{n:064x}"),
            source: "journal".into(),
        })
        .collect()
}

/// One queue transaction as `on_batch` runs it: the work, the commit, then the drill.
fn with_tx(manager: &mut Manager, work: impl FnOnce(&Connection, &mut Shared)) {
    let slot = manager.actions_slot().clone();
    discard_drill(&slot);
    let tx = manager.queue.0.db_mut().immediate().unwrap();
    {
        let mut guard = slot.lock().unwrap();
        work(&tx, guard.as_mut().unwrap());
    }
    tx.commit().unwrap();
    flush_drill(&slot);
}

/// The same transaction rolled back after the work (as `on_batch` on an error, or an admission
/// that fails): nothing it staged reaches the drill.
fn with_tx_rolled_back(manager: &mut Manager, work: impl FnOnce(&Connection, &mut Shared)) {
    let slot = manager.actions_slot().clone();
    discard_drill(&slot);
    let tx = manager.queue.0.db_mut().immediate().unwrap();
    {
        let mut guard = slot.lock().unwrap();
        work(&tx, guard.as_mut().unwrap());
    }
    tx.rollback().unwrap();
    discard_drill(&slot);
}

/// The health record without the drill's own entry (present only with the section).
fn production_health(manager: &Manager) -> serde_json::Value {
    let mut h = health(manager, at(T0 + 30));
    h.as_object_mut().unwrap().remove("block_drill");
    h
}

/// The same decisions for every manager: a storm and its would-block, a case without failures,
/// and the would-block's case decided again (a batch after a crash).
fn scenario(manager: &mut Manager) {
    let now = at(T0 + 30);
    with_tx(manager, |conn, shared| {
        put_logins(conn, &storm(DRILL), now).unwrap();
        decide_case(conn, shared, &event(4, DRILL), &[], true, None, now);
        decide_case(conn, shared, &event(5, "9.9.9.9"), &[], true, None, now);
    });
    with_tx(manager, |conn, shared| decide_case(conn, shared, &event(4, DRILL), &[], true, None, now));
}

fn outcomes(manager: &Manager) -> Vec<(String, String)> {
    let conn = manager.queue.0.db().conn();
    let mut s = conn.prepare("SELECT class, outcome FROM actions.action_outcomes ORDER BY seq").unwrap();
    s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(std::result::Result::unwrap).collect()
}

/// Every row of every table of the action ledger and of this module's queue tables.
fn production_records(manager: &Manager) -> Vec<String> {
    let conn = manager.queue.0.db().conn();
    let mut tables: Vec<String> = Vec::new();
    for (schema, filter) in [("actions", "1"), ("main", "name LIKE 'manager_action_%'")] {
        let mut s = conn.prepare(&format!("SELECT name FROM {schema}.sqlite_master WHERE type='table' AND {filter} ORDER BY name")).unwrap();
        tables.extend(s.query_map([], |r| r.get::<_, String>(0)).unwrap().map(|n| format!("{schema}.{}", n.unwrap())));
    }
    assert!(tables.iter().any(|t| t == "actions.action_outcomes"), "{tables:?}");
    let mut out = Vec::new();
    for t in tables {
        let mut s = conn.prepare(&format!("SELECT * FROM {t} ORDER BY rowid")).unwrap();
        let n = s.column_count();
        let rows = s
            .query_map([], |r| Ok((0..n).map(|i| format!("{:?}", r.get_ref(i).unwrap())).collect::<Vec<_>>().join("|")))
            .unwrap();
        for row in rows {
            out.push(format!("{t}: {}", row.unwrap()));
        }
    }
    out
}

fn policy_and_board(manager: &Manager) -> String {
    let guard = manager.actions_slot().lock().unwrap();
    let shared = guard.as_ref().unwrap();
    format!("{:?} {:?} {:?}", shared.policy, shadow_board(), shared.stats)
}

fn outbox(f: &Fx) -> Vec<String> {
    std::fs::read_dir(&f.paths.outbox).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect()
}

fn drill_stats(manager: &Manager) -> Option<crate::block_drill::Stats> {
    manager.actions_slot().lock().unwrap().as_ref().unwrap().drill.as_ref().map(|d| d.stats().clone())
}

#[test]
fn absent_the_drill_path_does_not_exist_and_present_production_records_are_identical() {
    // Without the section: no drill path, and its would-be files are never touched.
    let unused = bd::fx_for("002", 120);
    let dir_a = tempfile::tempdir().unwrap();
    let mut a = manager(&dir_a, LISTS, false);
    assert!(crate::site::SiteConfig::from_toml_str(&site_text(LISTS, false)).unwrap().actions().drill.is_none());
    assert!(drill_stats(&a).is_none());
    scenario(&mut a);
    assert!(outbox(&unused).is_empty());
    assert!(!unused.paths.ledger.exists());
    // With it, for the drill machine ("002" is the asset the decision names).
    let f = bd::fx_for("002", 120);
    let dir_b = tempfile::tempdir().unwrap();
    let mut b = manager(&dir_b, &format!("{LISTS}{}", drill_section(&f)), false);
    scenario(&mut b);
    // The shadow decisions and every production record are the same, byte for byte.
    assert_eq!(outcomes(&a), vec![("block_address".to_owned(), "would_act".to_owned())]);
    assert_eq!(outcomes(&a), outcomes(&b));
    assert_eq!(production_records(&a), production_records(&b));
    // Health: without the section no `block_drill` key at all; with it, only that key differs.
    assert!(health(&a, at(T0 + 30)).get("block_drill").is_none());
    assert_eq!(health(&a, at(T0 + 30)), production_health(&a));
    assert_eq!(production_health(&a), production_health(&b));
    assert_eq!(
        health(&b, at(T0 + 30))["block_drill"],
        serde_json::json!({"signed": 1, "written": 1, "write_failed": 0, "refused": 0,
            "refusals_not_written": 0, "poisoned": null, "last_code": null})
    );
    assert_eq!(health(&b, at(T0 + 30))["refused_live"], 0);
    assert_eq!(health(&b, at(T0 + 30))["errors"], 0);
    assert_eq!(policy_and_board(&a), policy_and_board(&b));
    let policy = b.actions_slot().lock().unwrap().as_ref().unwrap().policy.clone();
    for class in ActionClass::ALL {
        let mode = shadow_board().mode(&policy, class);
        assert!(matches!(mode, ClassMode::Shadow | ClassMode::Off), "{class:?}: {mode:?}");
        assert_ne!(mode, ClassMode::Live);
    }
    // One drill line, for the one would-block, signed once although the case was decided twice.
    let names = outbox(&f);
    assert_eq!(names.len(), 1, "{names:?}");
    let line = std::fs::read_to_string(f.paths.outbox.join(&names[0])).unwrap();
    assert!(bd::bridge_shape(&line));
    let profile = spud_execd::blockdrill::DrillProfile::parse(&bd::profile_text("002", 120)).unwrap();
    let facts = spud_execd::blockdrill::check_line(line.as_bytes(), &bd::drill_ring(), &profile, T0 + 31).unwrap();
    assert_eq!((facts.machine.as_str(), facts.address.to_string().as_str(), facts.seconds), ("002", DRILL, 900));
    assert_eq!(names[0], format!("{}.line", facts.manifest_id));
    bd::applier_admits(line.as_bytes(), "002", &bd::drill_ring(), T0 + 32, &mut Nonces::default()).unwrap();
    let s = drill_stats(&b).unwrap();
    assert_eq!((s.signed, s.written, s.refused), (1, 1, 0));
}

#[derive(Default)]
struct Nonces(BTreeSet<spud_proto::types::ManifestId>);
impl spud_response::admission::NonceLedger for Nonces {
    fn consume(&mut self, id: spud_proto::types::ManifestId, _: &spud_proto::Sha256Hex) -> std::result::Result<(), spud_proto::Rejected> {
        if self.0.insert(id) { Ok(()) } else { Err(spud_proto::Rejected::new("manifest_replayed")) }
    }
}

#[test]
fn a_protected_machine_never_would_block_so_the_drill_path_opens_nothing() {
    let f = bd::fx_for("002", 120);
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let mut a = manager(&dir_a, LISTS, true);
    let mut b = manager(&dir_b, &format!("{LISTS}{}", drill_section(&f)), true);
    scenario(&mut a);
    scenario(&mut b);
    assert!(outcomes(&b).iter().all(|(_, o)| o != "would_act"), "{:?}", outcomes(&b));
    assert_eq!(production_records(&a), production_records(&b));
    assert!(health(&a, at(T0 + 30)).get("block_drill").is_none());
    assert_eq!(production_health(&a), production_health(&b));
    assert!(outbox(&f).is_empty());
    assert!(!f.paths.ledger.exists(), "nothing is opened without a would-block");
    assert_eq!(drill_stats(&b).unwrap(), crate::block_drill::Stats::default());
}

#[test]
fn a_would_block_for_another_machine_is_refused_by_the_drill_and_recorded_as_before() {
    // The profile names another machine than the asset the decision is about.
    let f = bd::fx_for("003", 120);
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let mut a = manager(&dir_a, LISTS, false);
    let mut b = manager(&dir_b, &format!("{LISTS}{}", drill_section(&f)), false);
    scenario(&mut a);
    scenario(&mut b);
    assert_eq!(outcomes(&b), vec![("block_address".to_owned(), "would_act".to_owned())]);
    assert_eq!(production_records(&a), production_records(&b));
    assert!(health(&a, at(T0 + 30)).get("block_drill").is_none());
    assert_eq!(production_health(&a), production_health(&b));
    assert!(outbox(&f).is_empty());
    let rows: Vec<serde_json::Value> =
        std::fs::read_to_string(&f.paths.ledger).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0]["kind"].as_str(), rows[0]["code"].as_str()), (Some("refused"), Some("drill_wrong_machine")));
    assert_eq!(
        health(&b, at(T0 + 30))["block_drill"],
        serde_json::json!({"signed": 0, "written": 0, "write_failed": 0, "refused": 1,
            "refusals_not_written": 0, "poisoned": null, "last_code": "drill_wrong_machine"})
    );
}

#[test]
fn a_drill_whose_files_fail_custody_never_stops_the_shadow_step() {
    let f = bd::fx_for("002", 120);
    std::fs::set_permissions(&f.paths.key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let mut a = manager(&dir_a, LISTS, false);
    let mut b = manager(&dir_b, &format!("{LISTS}{}", drill_section(&f)), false);
    scenario(&mut a);
    scenario(&mut b);
    assert_eq!(production_records(&a), production_records(&b));
    assert_eq!(health(&b, at(T0 + 30))["errors"], 0);
    assert!(outbox(&f).is_empty());
    assert_eq!(drill_stats(&b).unwrap().last_code, Some("drill_key_custody"));
    assert_eq!(health(&b, at(T0 + 30))["block_drill"]["last_code"], "drill_key_custody");
    assert_eq!(production_health(&a), production_health(&b));
}

#[test]
fn the_drill_section_is_strict() {
    let f = bd::fx_for("002", 120);
    let good = drill_section(&f);
    crate::site::SiteConfig::from_toml_str(&site_text(&format!("{LISTS}{good}"), false)).unwrap();
    for bad in [
        good.replace("ledger_path", "ledger"),
        good.replace(&format!("ledger_path=\"{}\"\n", f.paths.ledger.display()), ""),
        format!("{good}extra=\"/x\"\n"),
        good.replace(&f.paths.key.display().to_string(), "cfg/key"),
        good.replace(&f.paths.key.display().to_string(), &format!("{}/../key", f.root.display())),
    ] {
        let err = crate::site::SiteConfig::from_toml_str(&site_text(&format!("{LISTS}{bad}"), false)).unwrap_err();
        assert!(matches!(err.code, "site_config_invalid" | "site_config_parse"), "{bad}: {err}");
    }
}

#[test]
fn a_rolled_back_transaction_reaches_no_drill() {
    let f = bd::fx_for("002", 120);
    let dir = tempfile::tempdir().unwrap();
    let mut b = manager(&dir, &format!("{LISTS}{}", drill_section(&f)), false);
    let now = at(T0 + 30);
    // The would-block is decided and its savepoint released, then the transaction rolls back.
    with_tx_rolled_back(&mut b, |conn, shared| {
        put_logins(conn, &storm(DRILL), now).unwrap();
        decide_case(conn, shared, &event(4, DRILL), &[], true, None, now);
        assert_eq!(shared.drill_staged.len(), 1, "staged inside the transaction, not signed");
        assert!(!f.paths.ledger.exists(), "nothing opened before the commit");
    });
    // No outbox line, no drill ledger, no signature counted, nothing left staged.
    assert!(outbox(&f).is_empty());
    assert!(!f.paths.ledger.exists());
    assert_eq!(drill_stats(&b).unwrap(), crate::block_drill::Stats::default());
    assert!(outcomes(&b).is_empty(), "the decision rolled back too");
    {
        let guard = b.actions_slot().lock().unwrap();
        let shared = guard.as_ref().unwrap();
        assert!(shared.drill_staged.is_empty() && shared.drill_step.is_empty());
    }
    // A later transaction with no would-block flushes nothing stale.
    with_tx(&mut b, |conn, shared| decide_case(conn, shared, &event(5, "9.9.9.9"), &[], true, None, now));
    assert!(outbox(&f).is_empty());
    assert!(!f.paths.ledger.exists());
    // Decided again and committed: one line, the budget used once.
    with_tx(&mut b, |conn, shared| {
        put_logins(conn, &storm(DRILL), now).unwrap();
        decide_case(conn, shared, &event(4, DRILL), &[], true, None, now);
    });
    assert_eq!(outbox(&f).len(), 1);
    let s = drill_stats(&b).unwrap();
    assert_eq!((s.signed, s.written, s.refused), (1, 1, 0));
}

#[test]
fn a_savepoint_that_rolls_back_stages_nothing() {
    let f = bd::fx_for("002", 120);
    let dir = tempfile::tempdir().unwrap();
    let mut b = manager(&dir, &format!("{LISTS}{}", drill_section(&f)), false);
    let dg = spud_proto::digest::sha256_hex(b"evidence");
    let case = format!("evt-{}", "04".repeat(32));
    let w = crate::block_drill::WouldBlock { case_id: &case, machine: "002", address: DRILL.parse().unwrap(), seconds: 900, evidence_digest: &dg, now: T0 };
    with_tx(&mut b, |conn, shared| {
        guarded(conn, shared, |_, shared| {
            shared.drill_step.push(crate::block_drill::StagedBlock::of(&w));
            Err(Error::new("test_failure"))
        });
        assert!(shared.drill_staged.is_empty() && shared.drill_step.is_empty());
        assert_eq!(shared.stats.errors, 1);
    });
    assert!(outbox(&f).is_empty());
    assert!(!f.paths.ledger.exists());
}
