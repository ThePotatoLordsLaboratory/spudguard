use serde::Deserialize;
use spud_detect::{RULES, RuleEngine, RuleEvent, baseline_rules};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn every_observed_live_id_has_exactly_one_census_entry() {
    let ids: Vec<String> = serde_json::from_str(include_str!("fixtures/live_ids.json")).unwrap();
    let census: serde_json::Value = serde_json::from_str(include_str!("../census.json")).unwrap();
    let entries = census["entries"].as_array().unwrap();
    let unique: BTreeSet<_> = entries.iter().map(|e| e["id"].as_str().unwrap()).collect();
    assert_eq!(entries.len(), unique.len(), "duplicate census IDs");
    assert!(!ids.is_empty());
    assert_eq!(ids.len(), ids.iter().collect::<BTreeSet<_>>().len());
    for id in ids {
        let entry = entries.iter().find(|e| e["id"] == id).unwrap_or_else(|| panic!("live ID {id} missing"));
        assert!(matches!(
            entry["status"].as_str(),
            Some("implemented" | "not-yet" | "blocked_rea" | "adapter_signature" | "blocked")
        ));
    }
}

#[test]
fn adapter_signatures_and_rea_holds_are_explicit() {
    let census: serde_json::Value = serde_json::from_str(include_str!("../census.json")).unwrap();
    let entries = census["entries"].as_array().unwrap();
    let rules = baseline_rules().unwrap();
    for id in ["400", "401", "402", "403", "200", "203", "544", "547", "SYSTEM:ESCALATION"] {
        let e = entries.iter().find(|e| e["id"] == id).unwrap();
        assert_eq!(e["status"], "adapter_signature");
        assert_eq!(e["kind"], "adapter_signature");
        // Provenance is a repo-relative or generic label, never a machine path.
        assert!(!e["source"].as_str().unwrap().is_empty() && !e["source"].as_str().unwrap().starts_with('/'));
        assert!(!e["ingest_mapping"].as_str().unwrap().is_empty());
        assert!(!rules.iter().any(|r| r.id.to_string() == id), "adapter must not become a Wazuh rule");
    }
    let id = "11";
    let e = entries.iter().find(|e| e["id"] == id).unwrap();
    assert_eq!(e["status"], "blocked");
    assert!(!e["blocked_reason"].as_str().unwrap().is_empty());
    assert!(!rules.iter().any(|r| r.id.to_string() == id));
}

#[derive(Deserialize)]
struct Case {
    name: String,
    fields: BTreeMap<String, String>,
    expected: Option<u32>,
}

#[test]
fn owner_rules_positive_negative_and_boundaries_in_full_corpus() {
    let cases: Vec<Case> = serde_json::from_str(include_str!("fixtures/owner_rules.json")).unwrap();
    for case in cases {
        let fields = case.fields.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let event = RuleEvent { asset: "synthetic", fields };
        let matched = RuleEngine::new(baseline_rules().unwrap()).unwrap().evaluate(&event, 0).unwrap();
        assert_eq!(matched.map(|m| m.id), case.expected, "{}", case.name);
        if let Some(m) = matched {
            let level = match m.id {
                100500 | 100721 => 10,
                100722 => 7,
                100723 => 4,
                100720 => 0,
                _ => panic!("unexpected rule"),
            };
            assert_eq!(m.level, level, "{}", case.name);
        }
    }
}

/// The census and the code at HEAD must agree: every typed rule and every native rule is
/// one implemented entry with the right level, nothing else is implemented, nothing not yet
/// built or blocked is in the code, and the totals are the counts.
#[test]
fn census_matches_the_code() {
    let census: serde_json::Value = serde_json::from_str(include_str!("../census.json")).unwrap();
    let entries = census["entries"].as_array().unwrap();
    let find = |id: &str| -> Vec<&serde_json::Value> { entries.iter().filter(|e| e["id"] == id).collect() };
    let rules = baseline_rules().unwrap();
    let mut code_ids = BTreeSet::new();
    for r in &rules {
        let id = r.id.to_string();
        let found = find(&id);
        assert_eq!(found.len(), 1, "typed rule {id} needs exactly one census entry");
        assert_eq!(found[0]["status"], "implemented", "typed rule {id}");
        assert_eq!(found[0]["level"], u64::from(r.level), "level of typed rule {id}");
        code_ids.insert(id);
    }
    for rule in RULES {
        let id = format!("native:{rule:?}");
        let found = find(&id);
        assert_eq!(found.len(), 1, "native rule {id} needs exactly one census entry");
        assert_eq!(found[0]["status"], "implemented", "native rule {id}");
        code_ids.insert(id);
    }
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    for e in entries {
        let id = e["id"].as_str().unwrap();
        let status = e["status"].as_str().unwrap();
        assert!(matches!(status, "implemented" | "not-yet" | "adapter_signature" | "blocked"), "{id}: {status}");
        if status == "implemented" {
            assert!(code_ids.contains(id), "census says {id} is implemented but the code has no such rule");
        } else {
            assert!(!code_ids.contains(id), "{id} is in the code but the census says {status}");
        }
        if matches!(status, "not-yet" | "blocked") {
            assert!(!e["scope"].as_str().unwrap_or("").is_empty(), "{id} must say what it needs");
        }
        *totals.entry(status.to_owned()).or_default() += 1;
    }
    let declared: BTreeMap<String, u64> = serde_json::from_value(census["totals"].clone()).unwrap();
    let declared: BTreeMap<String, u64> = declared.into_iter().filter(|(_, n)| *n > 0).collect();
    assert_eq!(declared, totals, "census totals");
    let ids: Vec<String> = serde_json::from_str(include_str!("fixtures/live_ids.json")).unwrap();
    let mut live: BTreeMap<String, u64> = BTreeMap::from([("observed_ids".to_owned(), ids.len() as u64)]);
    for id in &ids {
        let status = find(id)[0]["status"].as_str().unwrap().to_owned();
        *live.entry(status).or_default() += 1;
    }
    let declared: BTreeMap<String, u64> = serde_json::from_value(census["live_totals"].clone()).unwrap();
    assert_eq!(declared, live, "census live totals");
}
