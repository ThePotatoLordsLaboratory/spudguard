use spud_detect::{baseline_rules, rule_label};

const ALLOWED_GROUPS: &[&str] = &[
    "login",
    "login_failure",
    "session",
    "sudo",
    "account",
    "file_change",
    "process",
    "web",
    "network",
    "vulnerability",
    "sensor_health",
    "system",
    "self_test",
];

#[test]
fn every_baseline_rule_has_a_valid_label() {
    let rules = baseline_rules().unwrap();
    assert!(!rules.is_empty());
    for rule in &rules {
        let label = rule_label(rule.id).unwrap_or_else(|| {
            panic!("missing label for baseline rule id {}", rule.id);
        });
        let desc = label.description;
        assert!(!desc.is_empty(), "empty description for rule {}", rule.id);
        assert!(desc.len() <= 90, "description too long for rule {}: {}", rule.id, desc);
        assert!(
            desc.chars().next().is_some_and(|c| c.is_uppercase()),
            "description must start with a capital for rule {}: {}",
            rule.id,
            desc
        );
        assert!(
            !desc.contains('\n'),
            "description must not contain a line break for rule {}",
            rule.id
        );
        let id_text = rule.id.to_string();
        assert!(
            !desc.contains(&id_text),
            "description must not contain rule id {} as digits: {}",
            rule.id,
            desc
        );
        assert!(
            (1..=3).contains(&label.groups.len()),
            "group count for rule {}: {}",
            rule.id,
            label.groups.len()
        );
        let mut seen = std::collections::BTreeSet::new();
        for group in label.groups {
            assert!(
                ALLOWED_GROUPS.contains(group),
                "unknown group {:?} on rule {}",
                group,
                rule.id
            );
            assert!(seen.insert(group), "duplicate group {:?} on rule {}", group, rule.id);
        }
    }
}

#[test]
fn unknown_rule_id_has_no_label() {
    assert!(rule_label(4_000_000).is_none());
}
