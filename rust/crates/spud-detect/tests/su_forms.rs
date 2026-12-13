//! The `su` rules (5300 to 5305) on the line forms `su` writes today and on the older ones.
//! Names are made up. The members are those the manager's decoder gives a `su` line.
use spud_detect::{RuleEngine, RuleEvent, baseline_rules};

fn engine() -> RuleEngine {
    RuleEngine::new(baseline_rules().unwrap()).unwrap()
}

fn run(e: &mut RuleEngine, message: &str, members: &[(&str, &str)]) -> Option<u32> {
    let mut fields: std::collections::BTreeMap<&str, &str> =
        [("decoder", "su"), ("category", "syslog"), ("fts.eligible", "true"), ("location", "journald")].into_iter().collect();
    fields.insert("message", message);
    fields.extend(members.iter().copied());
    e.evaluate(&RuleEvent { asset: "host.example.test", fields }, 0).unwrap().map(|m| m.id)
}

/// The members the decoder gives for a pair of accounts.
fn pair<'a>(user: &'a str, target: &'a str) -> [(&'a str, &'a str); 3] {
    [("srcuser", user), ("dstuser", target), ("user", target)]
}

/// (line, who, to whom, the rule on the user's second `su`).
const FORMS: &[(&str, &str, &str, u32)] = &[
    // Today's forms (util-linux and shadow).
    ("(to root) alice on pts/0", "alice", "root", 5303),
    ("Successful su for root by alice", "alice", "root", 5303),
    ("(to bob) alice on pts/1", "alice", "bob", 5304),
    ("Successful su for bob by alice", "alice", "bob", 5304),
    ("FAILED SU (to root) alice on pts/0", "alice", "root", 5302),
    ("FAILED su for root by alice", "alice", "root", 5302),
    ("FAILED SU (to bob) alice on pts/1", "alice", "bob", 5301),
    ("FAILED su for bob by alice", "alice", "bob", 5301),
    // The older forms: the decisions they had before this change.
    ("alice to root on /dev/pts/0", "alice", "root", 5303),
    ("alice to bob on /dev/pts/0", "alice", "bob", 5304),
    ("+ pts/0 alice:root", "alice", "root", 5304),
    ("+ pts/0 alice:bob", "alice", "bob", 5304),
    ("- pts/0 alice:root", "alice", "root", 5302),
    ("- pts/0 alice:bob", "alice", "bob", 5301),
    ("BAD SU alice to root on /dev/pts/0", "alice", "root", 5302),
    ("BAD SU alice to bob on /dev/pts/0", "alice", "bob", 5301),
];

#[test]
fn every_form_reaches_its_rule_and_the_first_su_of_a_user_reaches_5305() {
    for (message, user, target, rule) in FORMS {
        let members = pair(user, target);
        let mut e = engine();
        let first = run(&mut e, message, &members);
        let second = run(&mut e, message, &members);
        assert_eq!(second, Some(*rule), "{message}");
        // 5305 sits above 5303 and 5304 on the first sighting; failures are not successes.
        let success = matches!(rule, 5303 | 5304);
        assert_eq!(first, Some(if success { 5305 } else { *rule }), "{message}");
    }
}

/// The older forms decided the same with no decoded members at all (an old record).
#[test]
fn older_forms_keep_their_decision_without_any_decoded_member() {
    for (message, _, _, rule) in &FORMS[8..] {
        let mut e = engine();
        run(&mut e, message, &[]);
        let want = if *rule == 5302 { 5301 } else { *rule };
        assert_eq!(run(&mut e, message, &[]), Some(want), "{message}");
        // The member `user` alone still reaches 5302.
    }
    let mut e = engine();
    assert_eq!(run(&mut e, "BAD SU alice to root on /dev/pts/0", &[("user", "root")]), Some(5302));
}

#[test]
fn rule_5302_reads_the_account_switched_to_like_rule_40101() {
    let mut e = engine();
    let msg = "FAILED SU (to root) alice on pts/0";
    assert_eq!(run(&mut e, msg, &[("dstuser", "root")]), Some(5302));
    assert_eq!(run(&mut e, msg, &[("srcuser", "root")]), Some(5302));
    assert_eq!(run(&mut e, msg, &[("user", "root")]), Some(5302));
    // The account switched to wins over the one switching.
    assert_eq!(run(&mut e, msg, &[("srcuser", "root"), ("dstuser", "bob")]), Some(5301));
    assert_eq!(run(&mut e, msg, &[("dstuser", "bob")]), Some(5301));
    // No account named: a failure, but not a failure to become root.
    assert_eq!(run(&mut e, msg, &[]), Some(5301));
}

#[test]
fn lines_that_name_no_accounts_do_not_reach_5302_to_5304() {
    for message in [
        "(to root)",
        "(to root) on pts/0",
        "(to root) alice",
        "Successful su for root by ",
        "Successful su for  by alice",
        "Successful su for root",
        "FAILED SU (to root)",
        "FAILED su for root by",
        "Authentication failure",
    ] {
        let mut e = engine();
        let got = run(&mut e, message, &[]);
        assert!(!matches!(got, Some(5302..=5304)), "{message}: {got:?}");
    }
    // A failure with no account named is the generic failure, never a failure to become root.
    let mut e = engine();
    assert_eq!(run(&mut e, "FAILED SU (to root)", &[]), Some(5301));
}

#[test]
fn su_labels_say_what_their_rules_do() {
    let word = |id: u32| spud_detect::rule_label(id).unwrap().description.to_ascii_lowercase();
    assert!(word(5301).contains("failed"));
    assert!(word(5302).contains("failed") && word(5302).contains("root"));
    assert!(word(5303).contains("successfully") && word(5303).contains("root"));
    assert!(word(5304).contains("successfully") && !word(5304).contains("root user"));
    assert!(word(5305).contains("first time"));
    assert!(!word(5300).contains("fail") && !word(5300).contains("success"));
}
