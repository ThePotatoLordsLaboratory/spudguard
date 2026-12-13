//! `backup-posture-check`: made-up digests and times; no backup, job or vault is touched.
use super::*;
use spud_backup::posture::{BackupPosture, LIMITATIONS, MAX_AGE_LIMIT_S};

const VERB: &str = "backup-posture-check";
pub(super) const DAY: i64 = 86_400;
pub(super) const OWN: u64 = 0xa1;
pub(super) const OFFSITE: u64 = 0xa2;
pub(super) const ODD: u64 = 0xa3;

/// The owner's limits, as command-line words: 2, 14 and 90 days.
pub(super) fn ages() -> [(&'static str, &'static Path); 3] {
    [
        ("--max-backup-age-secs", Path::new("172800")),
        ("--max-verify-age-secs", Path::new("1209600")),
        ("--max-restore-age-secs", Path::new("7776000")),
    ]
}
fn digest(n: u64) -> String {
    format!("{n:064x}")
}
fn vault(n: u64) -> Value {
    let (writable, key, distinct) = match n {
        OWN => ("yes", "yes", "no"),
        OFFSITE => ("no", "no", "yes"),
        _ => ("unknown", "unknown", "unknown"),
    };
    json!({"vault":digest(n),"writable_by_target":writable,"shares_root_key":key,"distinct_custody":distinct})
}
pub(super) fn written(vault: u64, n: u64, age: i64) -> Value {
    json!({"vault":digest(vault),"archive":digest(n),"outcome":"passed","written_at":NOW - age,"hold":"none",
           "verification":null,"restore":null})
}
pub(super) fn verified(vault: u64, n: u64, age: i64) -> Value {
    let check = json!({"archive":digest(n),"independent":"yes","outcome":"passed","at":NOW - age});
    with(written(vault, n, age), "/verification", check)
}
pub(super) fn restored(vault: u64, n: u64, age: i64) -> Value {
    let test =
        json!({"archive":digest(n),"disposable":"yes","integrity":"passed","application":"passed","at":NOW - age});
    with(verified(vault, n, age), "/restore", test)
}
pub(super) fn failed(vault: u64, age: i64) -> Value {
    with(with(written(vault, 1, age), "/archive", Value::Null), "/outcome", json!("failed"))
}
/// One target with all three vaults, or those named.
pub(super) fn target(n: u64, vaults: &[u64], points: &[Value]) -> Value {
    json!({"target":digest(n),"vaults":vaults.iter().map(|v| vault(*v)).collect::<Vec<_>>(),"points":points})
}
pub(super) fn evidence(targets: &[Value]) -> Value {
    json!({"schema":"spudguard.backup-evidence.v1","targets":targets})
}
fn run_at(v: &Value, now: Option<i64>) -> (u8, Value, String) {
    let d = Dir::new();
    let input = d.save(v);
    let mut paths = vec![("--input", input.as_path())];
    paths.extend(ages());
    both(VERB, &paths, now)
}
/// One target: the exit code, the report and the text. Both overall answers are always on one line.
fn one(vaults: &[u64], points: &[Value]) -> (u8, Value, String) {
    let (code, v, text) = run_at(&evidence(&[target(1, vaults, points)]), Some(NOW));
    let both = format!(
        "overall_state: {} | overall_trust_domain: {}\n",
        v["overall_state"].as_str().unwrap(),
        v["overall_trust_domain"].as_str().unwrap()
    );
    assert!(text.contains(&both), "{text}");
    for l in LIMITATIONS {
        assert!(text.contains(l), "{l}: {text}");
    }
    (code, v, text)
}
fn overall(v: &Value) -> (&str, &str) {
    (v["overall_state"].as_str().unwrap(), v["overall_trust_domain"].as_str().unwrap())
}

const PROVEN: &str = "disposable_restore_proven";
const SAME: &str = "same_root_key_domain";
const APART: &str = "independent_custody";

#[test]
fn zero_only_for_a_current_restore_proven_backup_in_independent_custody() {
    let (code, v, text) = one(&[OFFSITE], &[restored(OFFSITE, 10, 60)]);
    assert_eq!((code, overall(&v)), (0, (PROVEN, APART)));
    assert_eq!((&v["schema"], &v["authority"]), (&json!("spudguard.backup-posture.v1"), &json!("none")));
    assert!(text.starts_with("BACKUP POSTURE: RESTORE-PROVEN AND INDEPENDENT\n"), "{text}");
    assert!(!text.contains("WARNING"), "{text}");
    // The newest beside the target, and as good a copy elsewhere: good, and the vault is still named.
    let (code, v, text) = one(&[OWN, OFFSITE], &[restored(OWN, 10, 60), restored(OFFSITE, 11, 120)]);
    assert_eq!((code, overall(&v)), (0, (PROVEN, APART)));
    assert!(text.contains("WARNING: not_independent_trust_domain"), "{text}");
}

#[test]
fn restore_proven_under_the_targets_own_root_key_is_four_and_loud() {
    for (points, state, shown) in [
        (vec![restored(OWN, 10, 60)], PROVEN, "shown: disposable_restore_proven"),
        (vec![verified(OWN, 10, 60)], "integrity_verified", "shown: integrity_verified"),
        (vec![restored(OWN, 10, 60), failed(OWN, 120)], PROVEN, "shown: disposable_restore_proven"),
    ] {
        let (code, v, text) = one(&[OWN], &points);
        assert_eq!((code, overall(&v)), (4, (state, SAME)));
        assert!(text.starts_with("BACKUP POSTURE: NOT INDEPENDENT\n"), "{text}");
        for line in [
            "WARNING: not_independent_trust_domain",
            "can rewrite the\n  backups and their hashes",
            "NOT INDEPENDENT: good only inside",
            "last independent: NONE",
            shown,
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
        assert!(!text.contains("RESTORE-PROVEN AND INDEPENDENT"));
    }
}

/// The report's two overall answers can both be the good one while no single copy is: the newest
/// is beside the target, and the independent one is old, unproven or both.
#[test]
fn a_weaker_independent_copy_never_lends_its_custody_to_a_good_one_beside_the_target() {
    let stale = restored(OFFSITE, 11, 30 * DAY);
    let old_test = with(restored(OFFSITE, 11, 120), "/written_at", json!(NOW - 100 * DAY));
    let old_test = with(old_test, "/restore/at", json!(NOW - 95 * DAY));
    for weaker in [verified(OFFSITE, 11, 120), verified(OFFSITE, 11, 30 * DAY), stale, old_test] {
        let (code, v, text) = one(&[OWN, OFFSITE], &[restored(OWN, 10, 60), weaker]);
        assert_eq!((code, overall(&v)), (4, (PROVEN, APART)), "{v}");
        assert!(text.contains("BACKUP POSTURE: NOT INDEPENDENT"), "{text}");
        assert!(text.contains("there is an independent copy, but it does not show as much"), "{text}");
    }
}

#[test]
fn three_for_everything_else() {
    let dated = |at: Value| with(restored(OFFSITE, 10, 60), "/written_at", at);
    for (vaults, points, state, head) in [
        (vec![], vec![], "missing", "MISSING"),
        (vec![OFFSITE], vec![], "missing", "MISSING"),
        (vec![OFFSITE], vec![written(OFFSITE, 10, 60)], "backup_written", "WRITTEN, NOT VERIFIED"),
        (vec![OFFSITE], vec![verified(OFFSITE, 10, 60)], "integrity_verified", "VERIFIED, NOT RESTORE-PROVEN"),
        (vec![OFFSITE], vec![restored(OFFSITE, 10, 3 * DAY)], "stale", "STALE"),
        (vec![OWN], vec![restored(OWN, 10, 3 * DAY)], "stale", "STALE"),
        (vec![OFFSITE], vec![failed(OFFSITE, 10), restored(OFFSITE, 10, 60)], "failed", "FAILED"),
        (vec![OFFSITE], vec![dated(json!(NOW + 60))], "unknown", "UNKNOWN"),
        (vec![OFFSITE], vec![dated(Value::Null)], "unknown", "UNKNOWN"),
        // A check by the job itself, and one of another archive.
        (
            vec![OFFSITE],
            vec![with(restored(OFFSITE, 10, 60), "/verification/independent", json!("no"))],
            "unknown",
            "UNKNOWN",
        ),
        (
            vec![OFFSITE],
            vec![with(restored(OFFSITE, 10, 60), "/restore/archive", json!(digest(11)))],
            "unknown",
            "UNKNOWN",
        ),
        // Custody nobody described is not independent, and not known to be the target's own.
        (vec![ODD], vec![restored(ODD, 10, 60)], PROVEN, "RESTORE-PROVEN, CUSTODY NOT SHOWN"),
        // The newest is only verified, although an older one elsewhere is restore-proven.
        (
            vec![OWN, OFFSITE],
            vec![verified(OWN, 10, 60), restored(OFFSITE, 11, 120)],
            "integrity_verified",
            "VERIFIED, NOT RESTORE-PROVEN",
        ),
    ] {
        let (code, v, text) = one(&vaults, &points);
        assert_eq!((code, v["overall_state"].as_str()), (3, Some(state)), "{v}");
        assert!(text.starts_with(&format!("BACKUP POSTURE: {head}\n")), "{head}: {text}");
    }
    let (code, v, _) = run_at(&evidence(&[]), Some(NOW));
    assert_eq!((code, &v["findings"]), (3, &json!(["no_targets"])));
}

#[test]
fn the_worst_target_decides() {
    let good = target(1, &[OFFSITE], &[restored(OFFSITE, 10, 60)]);
    let beside = target(2, &[OWN], &[restored(OWN, 10, 60)]);
    let bare = target(3, &[OFFSITE], &[written(OFFSITE, 10, 60)]);
    for (targets, want) in [
        (vec![&good], 0),
        (vec![&good, &beside], 4),
        (vec![&beside, &good], 4),
        (vec![&good, &bare], 3),
        (vec![&beside, &bare], 3),
        (vec![&bare, &beside, &good], 3),
    ] {
        let targets: Vec<Value> = targets.into_iter().cloned().collect();
        let (code, v, text) = run_at(&evidence(&targets), Some(NOW));
        assert_eq!(code, want, "{v}");
        assert!(text.contains(&format!("Targets: {}\n", targets.len())));
        // The custody problem stays visible whatever else is wrong.
        assert_eq!(text.contains("WARNING: not_independent_trust_domain"), targets.contains(&beside));
    }
}

#[test]
fn the_latest_backup_is_shown_beside_the_last_good_ones() {
    let points = [written(OWN, 10, 60), verified(OWN, 11, 120), restored(OWN, 12, 180), verified(OFFSITE, 13, 240)];
    let (code, _, text) = one(&[OWN, OFFSITE], &points);
    assert_eq!(code, 3);
    let line = |name: &str, age: i64, n: u64| {
        let from = text.split(&format!("  {name}: ")).nth(1).unwrap_or_else(|| panic!("{name}: {text}"));
        assert!(from.starts_with(&format!("written {}\n", super::super::when(NOW - age))), "{name}: {from}");
        let archive = from.lines().nth(2).unwrap().trim();
        assert_eq!(archive, format!("archive {}", digest(n)), "{name}");
    };
    line("latest", 60, 10);
    line("last verified", 120, 11);
    line("last restore-proven", 180, 12);
    line("last independent", 240, 13);
    assert!(text.contains("latest_unverified_prior_point_preserved"), "{text}");
    // A run without a trusted time: which one is newest is not known, and not "none".
    let (_, _, text) = one(&[OFFSITE], &[with(written(OFFSITE, 10, 60), "/written_at", Value::Null)]);
    assert!(text.contains("  latest: not known: a run without a trusted time is recorded\n"), "{text}");
}

#[test]
fn without_a_trusted_clock_nothing_is_current() {
    let v = evidence(&[target(1, &[OFFSITE], &[restored(OFFSITE, 10, 60)])]);
    let (code, v, text) = run_at(&v, None);
    assert_eq!((code, overall(&v)), (3, ("unknown", APART)));
    assert_eq!((&v["clock_qualified"], &v["evaluated_at"]), (&json!(false), &Value::Null));
    assert!(text.contains("without a trusted clock") && text.contains("clock_unqualified"), "{text}");
    // The same evidence, read later: the clock is this host's, not the file's.
    let v = evidence(&[target(1, &[OFFSITE], &[restored(OFFSITE, 10, 60)])]);
    for (at, want) in [(NOW + 2 * DAY - 60, 0), (NOW + 2 * DAY - 59, 3), (NOW - 60 - 30, 0), (NOW - 60 - 31, 3)] {
        assert_eq!(run_at(&v, Some(at)).0, want, "{at}");
    }
}

#[test]
fn the_age_limits_are_the_callers_and_all_three_are_required() {
    let d = Dir::new();
    let input = d.save(&evidence(&[target(1, &[OFFSITE], &[restored(OFFSITE, 10, 60)])]));
    let go = |ages: &[(&str, &str)]| {
        let mut a = args(&["--json"], &[("--input", &input)]);
        a.extend(ages.iter().flat_map(|(k, v)| [(*k).to_owned(), (*v).to_owned()]));
        run(VERB, &a, &At(Some(NOW)))
    };
    let names = ["--max-backup-age-secs", "--max-verify-age-secs", "--max-restore-age-secs"];
    let (most, over) = (MAX_AGE_LIMIT_S.to_string(), (MAX_AGE_LIMIT_S + 1).to_string());
    for tight in names {
        let of = |n| names.map(|k| (k, if k == tight { n } else { "60" }));
        let (code, out) = go(&of("60"));
        assert_eq!(code, 0, "{out}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["max_age_s"], json!({"backup":60,"verification":60,"restore":60}));
        let (code, out) = go(&of("59"));
        assert!(code == 3 && out.contains("\"overall_state\":\"stale\""), "{tight}: {out}");
        assert_eq!(go(&of(&most)).0, 0);
        for bad in ["0", "-1", "+60", "60s", "1.5", " 60", "0x3c", "99999999999999999999", &over] {
            let (code, out) = go(&of(bad));
            assert!(code == 2 && out.contains("\"reason\":\"posture_max_age\""), "{bad}: {out}");
        }
        let missing: Vec<_> = of("60").into_iter().filter(|(k, _)| *k != tight).collect();
        let (code, out) = go(&missing);
        assert!(code == 2 && out.contains("\"reason\":\"invalid_arguments\""), "{out}");
        let twice: Vec<_> = of("60").into_iter().chain([(tight, "60")]).collect();
        assert!(go(&twice).1.contains("\"reason\":\"invalid_arguments\""));
    }
}

#[test]
fn evidence_is_strict_and_cannot_bring_its_own_clock_or_policy() {
    let d = Dir::new();
    let good = evidence(&[target(1, &[OWN, OFFSITE], &[restored(OFFSITE, 10, 60)])]);
    let mut all = Vec::new();
    objects(&good, String::new(), &mut all);
    assert_eq!(all.len(), 7);
    for pointer in &all {
        for extra in ["now", "evaluated_at", "max_age_s", "overall_state", "trust_domain"] {
            let mut v = good.clone();
            v.pointer_mut(pointer).unwrap().as_object_mut().unwrap().insert(extra.into(), json!(NOW));
            refused(VERB, &d.save(&v), "invalid_schema");
        }
    }
    for (pointer, to, reason) in [
        ("/schema", json!("spudguard.backup-evidence.v2"), "backup_evidence_schema"),
        ("/schema", json!("spudguard.backup-posture.v1"), "backup_evidence_schema"),
        ("/targets/0/target", json!("example-host"), "invalid_schema"),
        ("/targets/0/target", json!("0".repeat(64)), "posture_digest_zero"),
        ("/targets/0/points/0/vault", json!(digest(ODD)), "posture_undeclared_vault"),
        ("/targets/0/points/0/written_at", json!(-1), "posture_time_range"),
        ("/targets/0/points/0/outcome", json!("fine"), "invalid_schema"),
        ("/targets/0/vaults/1/vault", json!(digest(OWN)), "posture_duplicate_vault"),
    ] {
        refused(VERB, &d.save(&with(good.clone(), pointer, to)), reason);
    }
    let one = |n| target(n, &[], &[]);
    refused(VERB, &d.save(&evidence(&[one(1), one(1)])), "posture_duplicate_target");
    refused(VERB, &d.save(&evidence(&(1..=33).map(one).collect::<Vec<_>>())), "posture_target_limit");
    let doubled = good.to_string().replacen('{', "{\"targets\":[],", 1);
    refused(VERB, &d.put("input.json", doubled.as_bytes()), "duplicate_json_key");
    refused(VERB, &d.put("input.json", b"{"), "invalid_json");
    // A report is not evidence: an answer cannot be fed back in.
    let (_, report, _) = run_at(&good, Some(NOW));
    refused(VERB, &d.save(&report), "invalid_schema");
}

#[test]
fn a_snapshot_is_a_report_the_console_can_read_and_replaces_nothing() {
    for (points, want) in
        [(vec![restored(OFFSITE, 10, 60)], 0), (vec![restored(OWN, 10, 60)], 4), (vec![written(OWN, 10, 60)], 3)]
    {
        let d = Dir::new();
        let input = d.save(&evidence(&[target(1, &[OWN, OFFSITE], &points)]));
        let before = fs::read(&input).unwrap();
        let out = d.at("snapshot.json");
        let to = |path: &Path| {
            let mut paths = vec![("--input", input.as_path()), ("--output-snapshot", path)];
            paths.extend(ages());
            run(VERB, &args(&["--json"], &paths), &At(Some(NOW)))
        };
        let (code, json) = to(&out);
        assert_eq!(code, want, "{json}");
        let m = fs::symlink_metadata(&out).unwrap();
        assert!(m.is_file() && m.mode() & 0o7777 == 0o600 && m.nlink() == 1);
        let bytes = fs::read(&out).unwrap();
        assert_eq!(bytes, json.as_bytes());
        assert_eq!(BackupPosture::parse(&bytes).unwrap().to_canonical_json().unwrap(), json);
        symlink(d.at("nowhere"), d.at("link.json")).unwrap();
        for existing in [&out, &input, &d.at("link.json")] {
            let (code, text) = to(existing);
            assert!(code == 2 && text.contains("snapshot_exists"), "{text}");
        }
        assert_eq!((fs::read(&out).unwrap(), fs::read(&input).unwrap()), (bytes, before));
        // Nowhere but an owner-only directory, and an answer that could not be recorded is none.
        fs::create_dir(d.at("open")).unwrap();
        mode(&d.at("open"), 0o755);
        for (path, reason) in [
            (d.at("open").join("s.json"), "directory_permissions"),
            (d.at("absent").join("s.json"), "snapshot_directory"),
            (PathBuf::from("s.json"), "absolute_path_required"),
        ] {
            let (code, text) = to(&path);
            assert!(code == 2 && text.contains(reason), "{text}");
        }
        assert_eq!(d.names(), ["input.json", "link.json", "open", "snapshot.json"]);
    }
}

#[test]
fn the_text_of_the_widest_evidence_is_bounded_and_names_every_target() {
    let points: Vec<Value> = (0..8).map(|n| restored(OWN, 10 + n, 60 + n as i64)).collect();
    let targets: Vec<Value> = (1..=32).map(|n| target(n, &[OWN, OFFSITE, ODD], &points)).collect();
    let (code, v, text) = run_at(&evidence(&targets), Some(NOW));
    assert_eq!((code, v["targets"].as_array().unwrap().len()), (4, 32));
    assert!((1..=32).all(|n| text.contains(&format!("Target {}\n", digest(n)))));
    assert!(text.len() < 64 * 1024, "{}", text.len());
}
