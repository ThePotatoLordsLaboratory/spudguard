//! The optional AI budget pane and compatibility report through the offline overview and the
//! page panels: absent unless configured (an unconfigured overview and its panels are exactly as
//! before), read only from owner-only files, drawn unfolded when present.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::api::{Api, Config};
use crate::views::pages::{detail_folds, detail_panels};

fn api(config: Config) -> Api {
    Api {
        config: Arc::new(config),
        cases: Arc::new(crate::cases::Unconfigured),
        telemetry: Arc::new(crate::telemetry::NoFeeds),
        clock: Arc::new(|| 1_700_000_200.0),
    }
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn write(dir: &tempfile::TempDir, name: &str, body: &Value, mode: u32) -> std::path::PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, serde_json::to_vec(body).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn summary() -> Value {
    json!({"schema": crate::ai_budget::AI_BUDGET_SCHEMA, "generated_at_unix": 1_700_000_000u64,
           "authority": "none", "performs_nothing": true,
           "line3": {"status": "trial", "model": "27B", "permit": "quiet_only", "serving_attested": false,
                     "performs_nothing": true, "authority": "none"}})
}

fn manifest() -> Value {
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    json!({"schema": crate::compat::COMPAT_SCHEMA, "generated_at_unix": 1_700_000_000u64, "role": "manager",
           "current": {"version": "rel-1", "binary_sha256": a, "schema_version": 1},
           "target": {"version": "rel-2", "binary_sha256": b, "schema_version": 1},
           "rollback": {"binary_sha256": a, "checkpoint_rules": 7, "schema_version": 1},
           "checkpoint": {"state_rules": 7, "target_reader_rules": 8},
           "coupling": {"peer_role": "gateway", "peer_version": "rel-2", "same_version_required": true}})
}

/// The overview's members before this change, in order.
const MEMBERS: [&str; 17] = [
    "archive_configured", "collector_status", "connections", "coverage", "dns_telemetry", "evidence_read_only",
    "fleet_telemetry", "generated_at", "health", "mode", "nas_telemetry", "network_telemetry",
    "production_automatic_response", "queue_live", "read_only", "response_execution", "service",
];

#[test]
fn unconfigured_overview_and_panels_are_unchanged() {
    let status = api(Config::default()).overview();
    let keys: Vec<&str> = status.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, MEMBERS);
    for html in [detail_panels(&status).into_string(), detail_folds(&status).into_string()] {
        assert!(!html.contains("AI explanation and budget") && !html.contains("Release and recovery compatibility"));
    }
    // The panels after the notifications add no bytes at all without their members.
    let panels = detail_panels(&status).into_string();
    assert!(panels.ends_with("</div>"), "{}", &panels[panels.len().saturating_sub(40)..]);
}

#[test]
fn configured_files_reach_both_panels_unfolded() {
    let dir = private_dir();
    let config = Config {
        ai_budget_summary: Some(write(&dir, "ai.json", &summary(), 0o600)),
        release_compat_manifest: Some(write(&dir, "compat.json", &manifest(), 0o600)),
        ..Config::default()
    };
    let status = api(config).overview();
    assert_eq!(status["ai_budget"]["status"], "available");
    assert_eq!(status["release_compat"]["status"], "available");
    // The readiness panel still validates with the two extra members.
    assert!(crate::views::readiness::render_readiness_limits(Some(&status)).is_ok());
    for html in [detail_panels(&status).into_string(), detail_folds(&status).into_string()] {
        assert!(html.contains("AI explanation and budget") && html.contains("27B") && html.contains("Serving status not attested."));
        assert!(html.contains(crate::compat::NOT_A_RESTORE) && html.contains("missing_recovery_dependency"));
        // Never folded: the warnings stay visible.
        let ai = html.find("id=\"ai-budget\"").unwrap();
        let compat = html.find("id=\"release-compat\"").unwrap();
        for at in [ai, compat] {
            let before = &html[..at];
            assert!(before.matches("<details").count() == before.matches("</details>").count());
        }
    }
}

#[test]
fn unsafe_missing_or_invalid_files_fail_closed() {
    let dir = private_dir();
    let open = write(&dir, "open.json", &summary(), 0o644);
    let claims = write(&dir, "claims.json", &json!({"schema": crate::compat::COMPAT_SCHEMA, "verdict": "compatible"}), 0o600);
    let config = Config {
        ai_budget_summary: Some(open),
        release_compat_manifest: Some(claims),
        ..Config::default()
    };
    let status = api(config).overview();
    assert_eq!(status["ai_budget"], json!({"status": "unavailable", "reason": "snapshot_unreadable"}));
    assert_eq!(status["release_compat"], json!({"status": "unavailable", "reason": "snapshot_invalid"}));
    let config = Config { ai_budget_summary: Some(dir.path().join("absent.json")), ..Config::default() };
    let status = api(config).overview();
    assert_eq!(status["ai_budget"]["reason"], "snapshot_missing");
    assert!(status.get("release_compat").is_none());
    let html = detail_panels(&status).into_string();
    assert!(html.contains("The AI summary is not shown.") && !html.contains("Release and recovery compatibility"));
}

/// Pass 2 #4: a configured place that is relative or climbs with `..` is refused before the file
/// system is asked, even when it would resolve to a valid owner-only file.
#[test]
fn relative_or_parent_dir_paths_are_refused() {
    use crate::ai_budget::Unavailable;
    use crate::api::optional_private_read;
    let dir = private_dir();
    let good = write(&dir, "ai.json", &summary(), 0o600);
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::set_permissions(dir.path().join("sub"), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(optional_private_read(&good, 1 << 16).is_ok());
    let climbing = dir.path().join("sub").join("..").join("ai.json");
    assert!(climbing.exists(), "the climbing path resolves to the good file");
    for path in [std::path::PathBuf::from("ai.json"), std::path::PathBuf::from("./ai.json"), climbing.clone()] {
        assert_eq!(optional_private_read(&path, 1 << 16), Err(Unavailable::Unreadable), "{}", path.display());
    }
    // Through the overview the same refusal shows as an unreadable file.
    let status = api(Config { ai_budget_summary: Some(climbing), release_compat_manifest: Some("compat.json".into()), ..Config::default() }).overview();
    assert_eq!(status["ai_budget"], json!({"status": "unavailable", "reason": "snapshot_unreadable"}));
    assert_eq!(status["release_compat"], json!({"status": "unavailable", "reason": "snapshot_unreadable"}));
}

fn inventory() -> Value {
    json!({"schema": crate::integration_inventory::INVENTORY_SCHEMA, "generated_at_unix": 1_700_000_000u64,
           "authority": "none", "performs_nothing": true,
           "entries": [{"id": "dns-hour", "name": "DNS hour feed", "kind": "dns_feed", "selection_mode": "explicit",
                        "owner": "coordinator", "observed_state": "observed", "observed_at_unix": 1_700_000_100u64,
                        "receipt": "receipts/dns-0001", "reference_url": "https://example.org/x?token=abc",
                        "permissions": {"access": "read_only", "scope": "Reads the export.", "custody": "Console account."}},
                       {"id": "flow", "name": "Flow slots", "kind": "flow_slots", "selection_mode": "manual",
                        "owner": "coordinator", "observed_state": "observed",
                        "permissions": {"access": "read_only", "scope": "Reads slots.", "custody": "Gateway account."}}]})
}

/// Wave 6Q: the integration inventory joins the optional members: absent unless configured,
/// sanitized when present (a refused link never reaches the overview JSON), fail-closed otherwise.
#[test]
fn integration_inventory_member_is_optional_sanitized_and_fail_closed() {
    let status = api(Config::default()).overview();
    assert!(status.get("integration_inventory").is_none());
    assert!(!detail_panels(&status).into_string().contains("Integration inventory"));
    let dir = private_dir();
    let config = Config { integration_inventory: Some(write(&dir, "inv.json", &inventory(), 0o600)), ..Config::default() };
    let status = api(config).overview();
    assert_eq!(status["integration_inventory"]["status"], "available");
    let text = status.to_string();
    assert!(!text.contains("token=abc") && text.contains("url_secret_parameter"));
    assert!(crate::views::readiness::render_readiness_limits(Some(&status)).is_ok());
    for html in [detail_panels(&status).into_string(), detail_folds(&status).into_string()] {
        assert!(html.contains("Integration inventory") && html.contains("Flow slots") && !html.contains("observed_without_evidence"));
        assert!(html.contains("not qualified") && html.contains("url_secret_parameter") && !html.contains("token=abc"));
    }
    let open = Config { integration_inventory: Some(write(&dir, "open.json", &inventory(), 0o644)), ..Config::default() };
    let status = api(open).overview();
    assert_eq!(status["integration_inventory"], json!({"status": "unavailable", "reason": "snapshot_unreadable"}));
    assert!(detail_panels(&status).into_string().contains("The integration inventory is not shown."));
}
