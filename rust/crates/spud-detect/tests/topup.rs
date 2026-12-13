use spud_detect::{FIRST_SEEN_CAP, Predicate, RuleEngine, RuleEvent, TypedRule, baseline_rules};
use std::collections::BTreeMap;
fn event<'a>(asset: &'a str, fields: &[(&'a str, &'a str)]) -> RuleEvent<'a> {
    RuleEvent { asset, fields: fields.iter().copied().collect() }
}
fn run(e: &mut RuleEngine, fields: &[(&str, &str)], t: u64) -> Option<u32> {
    e.evaluate(&event("a", fields), t).unwrap().map(|m| m.id)
}
fn engine() -> RuleEngine {
    RuleEngine::new(baseline_rules().unwrap()).unwrap()
}
#[test]
fn internal_literals_and_boundaries() {
    for (id, text) in
        [(591, "ossec: File rotated "), (503, "Agent started"), (502, "Manager started"), (506, "Agent stopped")]
    {
        for body in [text.to_owned(), text.to_ascii_uppercase()] {
            assert_eq!(run(&mut engine(), &[("decoder", "ossec"), ("message", &body)], 0), Some(id));
        }
        let cut = text.get(..text.len() - 1).unwrap();
        assert_ne!(run(&mut engine(), &[("decoder", "ossec"), ("message", cut)], 0), Some(id));
        assert_ne!(run(&mut engine(), &[("decoder", "ossec"), ("category", "syslog"), ("message", text)], 0), Some(id));
    }
    assert_ne!(run(&mut engine(), &[("decoder", "ossec"), ("message", "xossec: File rotated ")], 0), Some(591));
}
#[test]
fn first_seen_transitions_and_missing_descriptors() {
    for (id, decoder, field, body) in
        [(501, "ossec", "extra_data", "Agent started"), (5403, "sudo", "srcuser", "neutral")]
    {
        let fields =
            [("decoder", decoder), ("message", body), ("fts.eligible", "true"), (field, "u"), ("location", "l")];
        let mut e = engine();
        assert_eq!(run(&mut e, &fields, 0), Some(id));
        assert_ne!(run(&mut e, &fields, 1), Some(id));
        let mut other = fields.to_vec();
        other.push(("srcip", "changed"));
        other.push(("dstuser", "root"));
        assert_ne!(run(&mut e, &other, 1), Some(id));
        other.retain(|(k, _)| *k != "location");
        other.push(("location", "other"));
        assert_eq!(run(&mut e, &other, 1), Some(id));
        for key in [field, "location", "fts.eligible"] {
            let missing: Vec<_> = fields.iter().copied().filter(|(k, _)| *k != key).collect();
            assert_ne!(run(&mut engine(), &missing, 0), Some(id));
        }
    }
    let mut e = engine();
    assert_eq!(
        run(
            &mut e,
            &[
                ("decoder", "sudo"),
                ("message", "incorrect password attempt"),
                ("srcuser", "u"),
                ("location", "l"),
                ("fts.eligible", "true")
            ],
            0
        ),
        Some(5401)
    );
    assert_ne!(
        run(&mut e, &[("decoder", "sudo"), ("srcuser", "u"), ("location", "l"), ("fts.eligible", "true")], 0),
        Some(5403)
    );
}
#[test]
fn first_seen_capacity_encoding_and_restart() {
    let mut e = engine();
    for n in 0..=FIRST_SEEN_CAP {
        assert_eq!(
            run(
                &mut e,
                &[("decoder", "sudo"), ("srcuser", &n.to_string()), ("location", "l"), ("fts.eligible", "true")],
                0
            ),
            Some(5403)
        );
    }
    assert_eq!(e.first_seen_len(), FIRST_SEEN_CAP);
    assert_eq!(e.coverage_gaps, 1);
    assert_eq!(e.first_seen_evictions, 1);
    assert_eq!(
        run(&mut e, &[("decoder", "sudo"), ("srcuser", "0"), ("location", "l"), ("fts.eligible", "true")], 0),
        Some(5403)
    );
    for legacy in [false, true] {
        let mut e = engine();
        if legacy {
            e = e.with_legacy_fts();
        }
        let one = [("decoder", "sudo"), ("srcuser", "a b"), ("location", "c"), ("fts.eligible", "true")];
        let two = [("decoder", "sudo"), ("srcuser", "a"), ("location", "b c"), ("fts.eligible", "true")];
        assert_eq!(run(&mut e, &one, 0), Some(5403));
        assert_eq!(run(&mut e, &two, 0) == Some(5403), !legacy);
        let prefix = "x".repeat(260);
        let suffix = format!("{prefix}y");
        assert_eq!(
            run(&mut e, &[("decoder", "sudo"), ("srcuser", &prefix), ("location", "c"), ("fts.eligible", "true")], 0),
            Some(5403)
        );
        assert_eq!(
            run(&mut e, &[("decoder", "sudo"), ("srcuser", &suffix), ("location", "c"), ("fts.eligible", "true")], 0)
                == Some(5403),
            !legacy
        );
    }
    assert_eq!(
        run(&mut engine(), &[("decoder", "sudo"), ("srcuser", "0"), ("location", "l"), ("fts.eligible", "true")], 0),
        Some(5403)
    );
}
#[test]
fn audit_and_raw_url_predicates() {
    for (body, yes) in [("prom=255", false), ("prom=256", true), ("prom=2560", true), ("old_prom=256", true)] {
        assert_eq!(
            run(&mut engine(), &[("decoder", "auditd"), ("AUDIT.TYPE", "xanom_promiscuousy"), ("message", body)], 0)
                == Some(80710),
            yes
        );
    }
    assert_ne!(run(&mut engine(), &[("decoder", "auditd"), ("message", "prom=256")], 0), Some(80710));
    for (url, yes) in [
        ("/a.swp", true),
        ("/a.bak", true),
        ("/.htaccess?q", true),
        ("/SERVER-STATUS", true),
        ("/.ssh/x", true),
        ("/.history", true),
        ("/wallet.dat", true),
        ("/a.swp?q", false),
        ("/aXbak", false),
        ("/%2essh", false),
        ("/walletXdat", false),
    ] {
        assert_eq!(
            run(&mut engine(), &[("category", "web-log"), ("decoder", "other-web"), ("url", url)], 0) == Some(31516),
            yes,
            "{url}"
        );
    }
    assert_ne!(
        run(&mut engine(), &[("decoder", "web-log"), ("url", "/wallet.dat"), ("status", "200")], 0),
        Some(31516)
    );
}
#[test]
fn system_accounts_fallback_and_group_trust() {
    let names = "apache mysql www nobody nogroup portmap named rpc mail ftp shutdown halt daemon bin postfix shell info guest psql user users console uucp lp sync sshd cdrom ossec";
    for name in names.split(' ') {
        for user in [name.to_owned(), name.to_uppercase()] {
            assert_eq!(
                run(&mut engine(), &[("decoder", "sshd"), ("message", "Accepted"), ("dstuser", &user)], 0),
                Some(40101)
            );
        }
        for user in [format!("x{name}"), format!("{name} ")] {
            assert_ne!(
                run(&mut engine(), &[("decoder", "sshd"), ("message", "Accepted"), ("dstuser", &user)], 0),
                Some(40101)
            );
        }
    }
    assert_eq!(
        run(&mut engine(), &[("decoder", "pam"), ("message", "session opened for user "), ("srcuser", "APACHE")], 0),
        Some(40101)
    );
    assert_ne!(
        run(
            &mut engine(),
            &[("decoder", "sshd"), ("message", "Accepted"), ("dstuser", "labuser"), ("srcuser", "nobody")],
            0
        ),
        Some(40101)
    );
    assert_ne!(
        run(
            &mut engine(),
            &[("decoder", "sshd"), ("message", "Failed"), ("dstuser", "nobody"), ("group", "authentication_success")],
            0
        ),
        Some(40101)
    );
}
#[test]
fn denied_threshold_window_and_global_cooldown() {
    let denied = [("decoder", "sshd"), ("message", "not allowed because")];
    for (age, yes) in [(119, true), (120, true), (121, false)] {
        let mut e = engine();
        for _ in 0..7 {
            assert_eq!(run(&mut e, &denied, 0), Some(5718));
        }
        assert_eq!(run(&mut e, &denied, age) == Some(5719), yes);
    }
    let mut e = engine();
    for _ in 0..7 {
        e.evaluate(&event("other", &denied), 0).unwrap();
    }
    assert_eq!(run(&mut e, &denied, 0), Some(5718));
    for delay in [59, 60, 61] {
        let mut e = engine();
        for _ in 0..8 {
            run(&mut e, &denied, 0);
        }
        // Different agent supplies fresh unmarked seeds but shares the cooldown.
        for _ in 0..7 {
            e.evaluate(&event("b", &denied), delay).unwrap();
        }
        assert_eq!(e.evaluate(&event("b", &denied), delay).unwrap().unwrap().id == 5719, delay >= 60);
    }
}
#[test]
fn summary_group_history_boundaries_keys_and_markers() {
    let fail = [("decoder", "pam"), ("message", "check pass; user unknown"), ("srcip", "raw")];
    let ok = [("decoder", "sshd"), ("message", "Accepted"), ("dstuser", "labuser"), ("srcip", "raw")];
    for age in [239, 240, 241] {
        let mut e = engine();
        for _ in 0..11 {
            assert_ne!(run(&mut e, &fail, 0), Some(40111));
        }
        assert_eq!(run(&mut e, &fail, 0), Some(40111));
        assert_eq!(run(&mut e, &ok, age) == Some(40112), age <= 240);
        // The omitted-frequency group dependency remains reusable until expiry.
        assert_eq!(run(&mut e, &ok, age) == Some(40112), age <= 240);
    }
    for age in [159, 160, 161] {
        let mut e = engine();
        for _ in 0..11 {
            run(&mut e, &fail, 0);
        }
        assert_eq!(run(&mut e, &fail, age) == Some(40111), age <= 160);
    }
    for change in ["missing", "different", "agent", "individual", "no-summary"] {
        let mut e = engine();
        if change != "no-summary" {
            for _ in 0..if change == "individual" { 1 } else { 12 } {
                run(&mut e, &fail, 0);
            }
        }
        let mut f = ok.to_vec();
        if change == "missing" {
            f.retain(|(k, _)| *k != "srcip");
        }
        if change == "different" {
            f.retain(|(k, _)| *k != "srcip");
            f.push(("srcip", "RAW"));
        }
        assert_ne!(
            e.evaluate(&event(if change == "agent" { "b" } else { "a" }, &f), 0).unwrap().map(|m| m.id),
            Some(40112)
        );
    }
    let mut e = engine();
    for _ in 0..12 {
        run(&mut e, &fail, 0);
    }
    assert_eq!(
        run(&mut e, &[("decoder", "sshd"), ("message", "Accepted"), ("dstuser", "nobody"), ("srcip", "raw")], 0),
        Some(40101)
    );
}
#[test]
fn groups_attach_to_authored_nodes_not_decoder_whitelist() {
    let mut rules = baseline_rules().unwrap();
    rules.insert(
        0,
        TypedRule {
            id: 99999,
            revision: 1,
            level: 3,
            parents: vec![],
            predicates: vec![
                Predicate::Equal("decoder", "qualified-other"),
                Predicate::Group("authentication_success"),
            ],
            frequency: None,
            ignore_seconds: 0,
            no_log: false,
            no_alert: false,
        },
    );
    let mut e = RuleEngine::new(rules).unwrap();
    assert_eq!(run(&mut e, &[("decoder", "qualified-other"), ("dstuser", "nobody")], 0), Some(40101));
    let empty = BTreeMap::from([("group", "authentication_success"), ("dstuser", "nobody")]);
    assert_ne!(e.evaluate(&RuleEvent { asset: "a", fields: empty }, 0).unwrap().map(|m| m.id), Some(40101));
}

#[test]
fn first_seen_byte_budget_and_stop_interleaving() {
    let mut e = engine();
    for n in 0..10 {
        let user = format!("{n}{}", "x".repeat(10_000));
        assert_eq!(
            run(&mut e, &[("decoder", "sudo"), ("srcuser", &user), ("location", "l"), ("fts.eligible", "true")], 0),
            Some(5403)
        );
    }
    assert!(e.first_seen_len() < 10);
    assert!(e.first_seen_evictions > 0);
    let mut e = engine();
    let stop = [
        ("decoder", "ossec"),
        ("extra_data", "node"),
        ("location", "l"),
        ("fts.eligible", "true"),
        ("message", "Agent stopped"),
    ];
    assert_eq!(run(&mut e, &stop, 0), Some(506));
    let mut start = stop.to_vec();
    start.retain(|(k, _)| *k != "message");
    start.push(("message", "Agent started"));
    assert_eq!(run(&mut e, &start, 0), Some(503));
}
#[test]
fn alternate_summary_producer_cross_service_and_source_presence() {
    let fail = [("decoder", "sshd"), ("message", "invalid user x"), ("srcip", "raw")];
    let mut e = engine();
    for _ in 0..7 {
        run(&mut e, &fail, 0);
    }
    assert_eq!(run(&mut e, &fail, 0), Some(5712));
    assert_eq!(
        run(
            &mut e,
            &[("decoder", "pam"), ("message", "session opened for user "), ("srcip", "raw"), ("dstuser", "labuser")],
            240
        ),
        Some(40112)
    );
    let mut e = engine();
    for _ in 0..12 {
        run(&mut e, &[("decoder", "pam"), ("message", "check pass; user unknown")], 0);
    }
    assert_ne!(run(&mut e, &[("decoder", "sshd"), ("message", "Accepted"), ("srcip", "raw")], 0), Some(40112));
}
/// A field name that differs from the authored one only in case must
/// not shadow the exact field: before the fix the first case-insensitive name in byte order
/// ("MESSAGE" < "Message" < "message") was read, so an extra upper-case member could hide a
/// matching message or supply a match the real message does not have. A record that carries
/// the name only in another case still matches, as before.
#[test]
fn pattern_reads_the_exact_field_before_a_case_variant() {
    let started = [("decoder", "ossec"), ("message", "Agent started"), ("MESSAGE", "neutral")];
    assert_eq!(run(&mut engine(), &started, 0), Some(503), "a case variant hid the real message");
    let forged = [("decoder", "ossec"), ("message", "neutral"), ("Message", "Agent started")];
    assert_ne!(run(&mut engine(), &forged, 0), Some(503), "a case variant supplied a match");
    let only_variant = [("decoder", "ossec"), ("MESSAGE", "Agent started")];
    assert_eq!(run(&mut engine(), &only_variant, 0), Some(503), "a lone case variant still matches");
}
