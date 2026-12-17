//! Tests of the backup posture page. Every report in `fixtures/backup-posture-*.json` is one
//! `spud-backup`'s own evaluation wrote, over made-up digests and times.

use super::*;
use crate::notification_backlog::tests::members;
use proptest::prelude::*;
use serde_json::{Value, json};

/// When the reports were evaluated.
const MADE: u64 = 1_700_000_140;
const DAY: u64 = 86_400;

/// Proven by a restore, in a vault the machine's own root can write.
pub(crate) const SAME_ROOT: &str = include_str!("fixtures/backup-posture-same-root.json");
/// The same, in a vault of independent custody.
pub(crate) const INDEPENDENT: &str = include_str!("fixtures/backup-posture-independent.json");
/// A job ran, and nothing else is recorded.
const WRITTEN: &str = include_str!("fixtures/backup-posture-written.json");
/// The newest run failed; earlier verified points, one of them held, remain. A second machine has none.
const PRIOR: &str = include_str!("fixtures/backup-posture-prior.json");
/// The newest run is proven in the machine's own vault; an older one is verified elsewhere.
const NEWEST_OWN: &str = include_str!("fixtures/backup-posture-newest-own.json");
pub(crate) const NO_CLOCK: &str = include_str!("fixtures/backup-posture-no-clock.json");
const EMPTY: &str = include_str!("fixtures/backup-posture-empty.json");
/// One machine with four vaults and eight points.
const WIDE: &str = include_str!("fixtures/backup-posture-wide.json");
const REAL: [&str; 8] = [SAME_ROOT, INDEPENDENT, WRITTEN, PRIOR, NEWEST_OWN, NO_CLOCK, EMPTY, WIDE];

fn value(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn with(mut v: Value, pointer: &str, new: Value) -> Value {
    *v.pointer_mut(pointer).unwrap_or_else(|| panic!("{pointer}")) = new;
    v
}

fn read(v: &Value) -> Result<BackupPosture> {
    parse(&serde_json::to_vec(v).unwrap())
}

/// The page, at the time the report was made.
fn page(text: &str) -> String {
    render(&parse(text.as_bytes()).unwrap(), MADE as f64, true).into_string()
}

/// The most targets and points the writer allows, from one real target.
pub(crate) fn widest() -> Value {
    let mut v = value(WIDE);
    let one = v["targets"][0].clone();
    v["targets"] = (0..MAX_TARGETS).map(|i| with(one.clone(), "/target", json!(format!("{:064x}", i + 1)))).collect();
    v
}

fn alerts(html: &str) -> usize {
    html.matches("role=\"alert\"").count()
}

// ------------------------------------------------------------------ the writer's own reports

#[test]
fn every_report_the_writer_makes_is_read_and_says_the_state_next_to_the_custody() {
    for text in REAL {
        assert!(parse(format!("{text}\n").as_bytes()).is_ok(), "one line break may follow");
        let html = page(text);
        // One right under the other, every time either is said.
        let (state, custody) = (html.matches("<dt>Newest backup</dt>").count(), html.matches("<dt>Vault custody</dt>").count());
        assert_eq!((state, custody), (value(text)["targets"].as_array().unwrap().len() + 1, state), "{text}");
        for part in html.split("<dt>Newest backup</dt>").skip(1) {
            let between = &part[..part.find("<dt>").unwrap()];
            assert!(part[between.len()..].starts_with("<dt>Vault custody</dt>"), "{between}");
        }
        for (code, words) in LIMITATIONS {
            assert!(html.contains(code) && html.contains(words), "{code}");
        }
        assert!(
            html.contains("<details class=\"fold\" id=\"backup-evidence-commands\">")
                && html.contains("<div class=\"fold-body\">")
                && html.contains("spudd verify-backup --snapshot ")
                && html.contains("spudctl backup-evidence-record --backup-dir ")
                && html.contains("--writable-by-target yes --shares-root-key yes --distinct-custody no --verified yes --output ")
                && html.contains("spudctl backup-posture-refresh --evidence-dir ")
                && html.contains("--max-backup-age-secs ")
                && !html.contains("<form")
        );
    }
}

// ------------------------------------------------------------------ custody

#[test]
fn a_vault_the_machine_controls_is_an_alert_however_good_its_backups_are() {
    let html = page(SAME_ROOT);
    assert_eq!(alerts(&html), 2, "for the report, and for the machine");
    // The very first thing on the page, before the state that looks good.
    assert!(html.starts_with("<div class=\"notice tone-bad\" role=\"alert\">"), "{html}");
    let at = |words: &str| html.find(words).unwrap_or_else(|| panic!("{words}"));
    assert!(at(NOT_INDEPENDENT) < at("Disposable restore proven"));
    assert!(html.contains("not_independent_trust_domain") && html.contains("Not independent") && html.contains("no_independent_recovery_point"));
    // Proven, and still nothing on the page is drawn as good or as independent.
    for forbidden in ["tone-ok", "mark-ok", "Independent custody"] {
        assert!(!html.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn only_a_recent_proven_newest_point_in_independent_custody_is_drawn_as_good() {
    let html = page(INDEPENDENT);
    assert!(html.contains("tone-ok") && alerts(&html) == 0);
    assert!(html.contains("as somebody declared"), "custody is never a fact");
    let b = parse(INDEPENDENT.as_bytes()).unwrap();
    assert!(!render(&b, MADE as f64, false).into_string().contains("tone-ok"), "a file that is not recent");
    for text in REAL.into_iter().filter(|t| *t != INDEPENDENT) {
        assert!(!page(text).contains("tone-ok"), "{text}");
    }
}

#[test]
fn an_independent_copy_that_is_not_the_newest_does_not_lend_it_its_custody() {
    let v = value(NEWEST_OWN);
    assert_eq!((v["overall_state"].as_str(), v["overall_trust_domain"].as_str()), (Some("disposable_restore_proven"), Some("independent_custody")));
    let html = page(NEWEST_OWN);
    assert_eq!(alerts(&html), 2);
    assert!(html.contains("The independent copy is not the newest."));
    // Restore-proven is the one copy and independent is the other: both cards say so.
    assert_eq!(html.matches("Independent copy is weaker").count(), 2, "{html}");
    assert!(!html.contains("tone-ok"));
}

#[test]
fn custody_nobody_recorded_is_never_read_as_independent() {
    let html = page(WRITTEN);
    assert!(html.contains("Custody not known") && html.contains("trust_domain_unknown") && !html.contains("Independent custody"));
    // A report whose overall custody is only unknown still opens with the alert for the vault found.
    assert_eq!(value(PRIOR)["overall_trust_domain"], "unknown");
    assert!(page(PRIOR).starts_with("<div class=\"notice tone-bad\" role=\"alert\">"));
}

// ------------------------------------------------------------------ the rungs

/// The three cells of every recovery point, as (written, integrity, restore).
fn rows(html: &str) -> Vec<[String; 3]> {
    html.split("<td data-label=\"Archive, vault\">")
        .skip(1)
        .map(|row| {
            ["Backup written", "Integrity verified", "Disposable restore proven"].map(|column| {
                let cell = row.split(&format!("<td data-label=\"{column}\">")).nth(1).unwrap();
                cell[..cell.find("</td>").unwrap()].to_owned()
            })
        })
        .collect()
}

#[test]
fn written_verified_and_restore_proven_are_three_statements() {
    let html = page(WRITTEN);
    for column in ["Backup written", "Integrity verified", "Disposable restore proven"] {
        assert!(html.contains(&format!("<th scope=\"col\">{column}</th>")), "{column}");
    }
    let [written, integrity, restore] = &rows(&html)[0];
    assert!(written.contains("Written") && written.contains("recent enough"));
    for none in [integrity, restore] {
        assert!(none.contains("No</span>: nothing recorded"), "{none}");
    }
    assert!(html.contains("Not verified, and not shown to restore.") && html.contains("Backup written, no more"));

    let [written, integrity, restore] = &rows(&page(SAME_ROOT))[0];
    assert!(written.contains("Written") && integrity.contains("Verified") && restore.contains("Proven"));
    // Passed, and worth nothing: the check it rests on was not independent.
    let [_, integrity, restore] = &rows(&page(WIDE))[0];
    assert!(integrity.contains("checked by nothing independent") && restore.contains("not restored into a disposable target"));
    // With no trusted clock what passed did pass, and is not current.
    let [written, ..] = &rows(&page(NO_CLOCK))[0];
    assert!(written.contains("tone-unknown") && written.contains("how long ago is not known"));
}

#[test]
fn a_failed_run_hides_no_earlier_point_and_no_hold() {
    let html = page(PRIOR);
    assert!(html.contains("The newest run is not verified."));
    let side = &html[html.find("<h3>Side by side</h3>").unwrap()..html.find("<h3>Every recovery point</h3>").unwrap()];
    let mut at = 0;
    for (which, shown) in [
        ("Newest run", "Failed"),
        ("Last verified", "Integrity verified, not restored"),
        ("Last restore-proven", "Held"),
        ("Last in independent custody", "Too old"),
    ] {
        at += side[at..].find(&format!("<th scope=\"row\">{which}</th>")).unwrap_or_else(|| panic!("{which}"));
        let row = &side[at..at + side[at..].find("</tr>").unwrap()];
        assert!(row.contains(shown), "{which}: {row}");
    }
    assert_eq!(rows(&html).len(), 3, "every point is listed");
    assert!(html.contains("hold_preserved") && html.contains("No recovery point is recorded."));
    // A machine with no vault and no point says so.
    assert!(html.contains("None named") && html.contains("tone-bad\"><span class=\"mark mark-bad\" aria-hidden=\"true\"></span>No backup"));
}

#[test]
fn evidence_that_ages_after_the_report_was_made_is_said_to() {
    let b = parse(INDEPENDENT.as_bytes()).unwrap();
    let at = |now: u64| render(&b, now as f64, true).into_string();
    // The backup may be two days old, and was ten minutes old.
    assert!(!at(MADE + 2 * DAY - 600).contains("too old by now"));
    let late = at(MADE + 2 * DAY - 599);
    assert!(late.contains("Some evidence is too old by now.") && !late.contains("tone-ok"));
    // A clock that cannot be read, or is behind the report, ages nothing and panics on nothing.
    for now in [f64::NAN, f64::INFINITY, f64::MAX, -1.0, 0.0] {
        render(&b, now, false);
    }
    assert!(!render(&parse(NO_CLOCK.as_bytes()).unwrap(), f64::MAX, true).into_string().contains("too old by now"));
}

// ------------------------------------------------------------------ refusals

#[test]
fn a_report_that_claims_more_than_its_facts_is_refused() {
    for (text, pointer, new) in [
        (SAME_ROOT, "/overall_trust_domain", json!("independent_custody")),
        (SAME_ROOT, "/overall_state", json!("integrity_verified")),
        (SAME_ROOT, "/findings", json!([])),
        (SAME_ROOT, "/findings", json!(["no_independent_recovery_point", "not_independent_trust_domain"])),
        (SAME_ROOT, "/findings", json!(["not_independent_trust_domain", "not_independent_trust_domain", "no_independent_recovery_point"])),
        (SAME_ROOT, "/targets/0/findings", json!(["no_independent_recovery_point"])),
        (SAME_ROOT, "/targets/0/trust_domain", json!("independent_custody")),
        (SAME_ROOT, "/targets/0/vaults/0/trust_domain", json!("independent_custody")),
        (SAME_ROOT, "/targets/0/points/0/trust_domain", json!("independent_custody")),
        (SAME_ROOT, "/targets/0/latest/trust_domain", json!("unknown")),
        // The facts changed, and the conclusions left as they were.
        (INDEPENDENT, "/targets/0/vaults/0/evidence/shares_root_key", json!("yes")),
        (INDEPENDENT, "/targets/0/vaults/0/evidence/distinct_custody", json!("unknown")),
        (INDEPENDENT, "/targets/0/points/0/evidence/outcome", json!("failed")),
        (INDEPENDENT, "/targets/0/points/0/evidence/hold", json!("held")),
        (INDEPENDENT, "/targets/0/points/0/evidence/restore/disposable", json!("no")),
        (INDEPENDENT, "/targets/0/points/0/evidence/verification", json!(null)),
        (INDEPENDENT, "/targets/0/points/0/evidence/verification/at", json!(1)),
        (INDEPENDENT, "/max_age_s/backup", json!(1)),
        (INDEPENDENT, "/evaluated_at", json!(MADE + 365 * DAY)),
        (INDEPENDENT, "/clock_qualified", json!(false)),
        (NO_CLOCK, "/clock_qualified", json!(true)),
        (NO_CLOCK, "/findings", json!([])),
        // Written is not verified is not proven.
        (WRITTEN, "/targets/0/points/0/assurance", json!("integrity_verified")),
        (WRITTEN, "/targets/0/points/0/status", json!("disposable_restore_proven")),
        (WRITTEN, "/targets/0/points/0/integrity", json!({"state": "current", "reason": "within_max_age"})),
        (WRITTEN, "/targets/0/points/0/written", json!({"state": "current", "reason": "past_max_age"})),
        (WRITTEN, "/targets/0/latest_status", json!("integrity_verified")),
        // The earlier point, or the failure after it, left out.
        (PRIOR, "/targets/0/last_verified_recovery_point", json!(null)),
        (PRIOR, "/targets/0/latest", json!(null)),
        (PRIOR, "/targets/0/findings", json!(["not_independent_trust_domain", "latest_unverified_prior_point_preserved", "failed_point_recorded"])),
        (EMPTY, "/findings", json!([])),
        (EMPTY, "/overall_state", json!("disposable_restore_proven")),
    ] {
        assert_eq!(read(&with(value(text), pointer, new.clone())).unwrap_err(), CONTRADICTION, "{pointer} {new}");
    }
    // The points or the targets in another order.
    for pointer in ["/targets", "/targets/0/points", "/targets/0/vaults"] {
        let mut v = value(PRIOR);
        v.pointer_mut(pointer).unwrap().as_array_mut().unwrap().reverse();
        assert_eq!(read(&v).unwrap_err(), CONTRADICTION, "{pointer}");
    }
}

#[test]
fn any_authority_version_or_statement_but_the_writers_is_refused() {
    for (pointer, new, code) in [
        ("/authority", json!("restore"), AUTHORITY),
        ("/authority", json!(""), AUTHORITY),
        ("/schema", json!("spudguard.backup-posture.v2"), UNSUPPORTED),
        ("/limitations", json!([]), UNSUPPORTED),
        ("/limitations/3", json!("local_hashes_are_proof"), UNSUPPORTED),
    ] {
        assert_eq!(read(&with(value(INDEPENDENT), pointer, new)).unwrap_err(), code, "{pointer}");
    }
}

#[test]
fn a_member_missing_or_not_known_is_refused_wherever_it_is() {
    for text in [PRIOR, INDEPENDENT, NO_CLOCK] {
        let v = value(text);
        for (at, name) in members(&v) {
            let mut without = v.clone();
            let object = if at.is_empty() { &mut without } else { without.pointer_mut(&at).unwrap() };
            object.as_object_mut().unwrap().remove(&name);
            assert_eq!(read(&without).unwrap_err(), FORMAT, "{at}/{name} absent");
            let mut more = v.clone();
            let object = if at.is_empty() { &mut more } else { more.pointer_mut(&at).unwrap() };
            object["note"] = json!("planted-text");
            assert_eq!(read(&more).unwrap_err(), FORMAT, "{at}/note");
        }
    }
}

#[test]
fn anything_but_bounded_canonical_json_is_refused() {
    let v = value(INDEPENDENT);
    for bytes in [
        serde_json::to_vec_pretty(&v).unwrap(),
        format!(" {INDEPENDENT}").into_bytes(),
        format!("{INDEPENDENT}\n\n").into_bytes(),
        INDEPENDENT.replacen('{', "{\"authority\":\"none\",", 1).into_bytes(),
        INDEPENDENT.replace("1700000140", "1700000140.0").into_bytes(),
        INDEPENDENT.as_bytes()[..INDEPENDENT.len() - 1].to_vec(),
        vec![b' '; MAX_POSTURE_JSON_BYTES + 1],
        b"\xff\xfe{}".to_vec(),
        b"[]".to_vec(),
        b"null".to_vec(),
        Vec::new(),
        "[".repeat(10_000).into_bytes(),
    ] {
        assert_eq!(parse(&bytes).unwrap_err(), FORMAT, "{}", String::from_utf8_lossy(&bytes[..bytes.len().min(60)]));
    }
    let zero = json!("0".repeat(64));
    for (pointer, new) in [
        ("/targets/0/target", json!("host-a")),
        ("/targets/0/target", zero.clone()),
        ("/targets/0/vaults/0/evidence/vault", zero.clone()),
        ("/targets/0/points/0/evidence/archive", zero),
        ("/targets/0/points/0/evidence/vault", json!("9".repeat(64))),
        ("/targets/0/points/0/evidence/written_at", json!(-1)),
        ("/targets/0/points/0/evidence/restore/at", json!(MAX_TIME_S + 1)),
        ("/evaluated_at", json!(i64::MAX)),
        ("/max_age_s/restore", json!(0)),
        ("/max_age_s/restore", json!(i64::MAX)),
        ("/overall_state", json!("compromise_proof")),
        ("/targets/0/vaults", json!([])),
    ] {
        assert_eq!(read(&with(value(INDEPENDENT), pointer, new.clone())).unwrap_err(), FORMAT, "{pointer} {new}");
    }
    // The same point, vault or target twice; one too many of any.
    for pointer in ["/targets", "/targets/0/points", "/targets/0/vaults"] {
        let mut v = value(INDEPENDENT);
        let list = v.pointer_mut(pointer).unwrap().as_array_mut().unwrap();
        list.push(list[0].clone());
        assert_eq!(read(&v).unwrap_err(), FORMAT, "{pointer}");
    }
    let mut over = widest();
    let extra = with(over["targets"][0].clone(), "/target", json!(format!("{:064x}", MAX_TARGETS + 1)));
    over["targets"].as_array_mut().unwrap().push(extra);
    assert_eq!(read(&over).unwrap_err(), FORMAT);
}

#[test]
fn the_widest_report_fits_the_page() {
    let v = widest();
    let bytes = serde_json::to_vec(&v).unwrap();
    assert!(bytes.len() <= MAX_POSTURE_JSON_BYTES, "{}", bytes.len());
    let b = parse(&bytes).unwrap();
    assert_eq!(b.targets.iter().map(|t| t.points.len()).sum::<usize>(), MAX_TOTAL_POINTS);
    let html = render(&b, MADE as f64, true).into_string();
    assert!(html.len() + 64 * 1024 <= crate::opt_in::MAX_PAGE_BYTES, "{}", html.len());
}

proptest! {
    #[test]
    fn hostile_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse(&bytes);
    }

    /// No one byte changed in a report of a vault the machine controls makes it look well.
    #[test]
    fn one_changed_byte_never_shows_a_better_backup(at in 0usize..4096, byte in any::<u8>()) {
        let mut bytes = SAME_ROOT.as_bytes().to_vec();
        let at = at % bytes.len();
        bytes[at] = byte;
        if let Ok(b) = parse(&bytes) {
            let html = render(&b, MADE as f64, true).into_string();
            prop_assert!(html.starts_with("<div class=\"notice tone-bad\" role=\"alert\">") && !html.contains("tone-ok"));
        }
    }
}
