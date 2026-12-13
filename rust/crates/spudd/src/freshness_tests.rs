#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NOW: f64 = 1_800_000_000.0;

fn at(seconds_ago: f64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs_f64(NOW - seconds_ago)
}

/// A file in `dir` last modified `seconds_ago` before [`NOW`].
fn file(dir: &Path, name: &str, seconds_ago: f64, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    std::fs::File::options().write(true).open(&path).unwrap().set_modified(at(seconds_ago)).unwrap();
    path
}

fn codes(out: &Json) -> Vec<(String, String)> {
    out["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (l["code"].as_str().unwrap().to_owned(), l["name"].as_str().unwrap().to_owned()))
        .collect()
}

fn section(text: &str) -> FreshnessSection {
    let s: FreshnessSection = toml::from_str(text).unwrap();
    s.validate().unwrap();
    s
}

#[test]
fn a_stalled_feed_gives_one_line_and_a_fresh_one_none() {
    let watch = Watch::new(&FreshnessSection::default());
    let stalled = json!({
        "unifi": {"state": "stale", "file_age_seconds": 1500.0, "stale_after_seconds": 600},
        "flow": {"state": "following", "file_age_seconds": 30.0, "stale_after_seconds": 600},
        "truenas": {"state": "following", "file_age_seconds": 9_000.0},
    });
    let out = watch.look(&stalled, NOW);
    assert_eq!(codes(&out), vec![("input_stale".to_owned(), "unifi".to_owned())]);
    assert_eq!(out["inputs"]["flow"], "fresh");
    assert_eq!(out["inputs"]["truenas"], "no_limit", "an old file without a limit is not judged");
    assert!(out["lines"][0]["text"].as_str().unwrap().contains("no new data for 25 min; its limit is 10 min"));
    assert_eq!(out["counts"]["input_stale"], 1);

    // The agents input keeps its reading state and says `stale` beside it.
    let flagged = json!({"agents": {"state": "following", "stale": true, "file_age_seconds": 4000.0, "stale_after_seconds": 900}});
    assert_eq!(codes(&watch.look(&flagged, NOW)), vec![("input_stale".to_owned(), "agents".to_owned())]);
    let caught_up = json!({"agents": {"state": "following", "stale": false, "file_age_seconds": 100.0, "stale_after_seconds": 900}});
    assert!(codes(&watch.look(&caught_up, NOW)).is_empty());
    assert_eq!(unwatched_now(&json!({"freshness": watch.look(&flagged, NOW)})), vec!["feeds.agents".to_owned()]);
    assert!(unwatched_now(&json!({"freshness": watch.look(&caught_up, NOW)})).is_empty());
}

#[test]
fn an_old_status_file_gives_one_line_and_a_recent_one_none() {
    let dir = tempfile::tempdir().unwrap();
    let old = file(dir.path(), "old.json", 7_200.0, "{}");
    let recent = file(dir.path(), "recent.json", 60.0, "{}");
    let text = format!(
        "[[status]]\nname = \"collector-health\"\npath = \"{}\"\nmax_age_seconds = 900\n\
         [[status]]\nname = \"dns-snapshot\"\npath = \"{}\"\nmax_age_seconds = 900\n",
        old.display(),
        recent.display()
    );
    let out = Watch::new(&section(&text)).look(&json!({}), NOW);
    assert_eq!(codes(&out), vec![("status_old".to_owned(), "collector-health".to_owned())]);
    assert_eq!(out["status"]["dns-snapshot"]["state"], "fresh");
    assert!(out["lines"][0]["text"].as_str().unwrap().contains("last written 2 h ago; its limit is 15 min"));
    let health = json!({"freshness": out});
    assert_eq!(unwatched_now(&health), vec!["status.collector-health".to_owned()]);
    assert_eq!(crate::watch_health::freshness_trouble(&health["freshness"]), (1, 0, 0));
}

#[test]
fn a_file_dated_ahead_of_now_past_its_limit_is_not_fresh() {
    let dir = tempfile::tempdir().unwrap();
    for (ahead, status, job) in [(60.0, "fresh", "ran"), (7_200.0, "old", "ran"), (86_400.0, "old", "overdue")] {
        let path = file(dir.path(), "dated.json", -ahead, "{}");
        let text = format!(
            "[[status]]\nname = \"collector-health\"\npath = {path:?}\nmax_age_seconds = 900\n\
             [[job]]\nname = \"backup\"\npath = {path:?}\nperiod_seconds = 3600\ngrace_seconds = 3600\n"
        );
        let out = Watch::new(&section(&text)).look(&json!({}), NOW);
        assert_eq!((&out["status"]["collector-health"]["state"], &out["jobs"]["backup"]["state"]), (&json!(status), &json!(job)));
        let lines = [("old", "status_old"), ("overdue", "job_overdue")];
        let told: Vec<_> = lines.into_iter().filter(|(s, _)| [status, job].contains(s)).map(|(_, c)| c.to_owned()).collect();
        assert_eq!(codes(&out).into_iter().map(|(c, _)| c).collect::<Vec<_>>(), told);
        for line in out["lines"].as_array().unwrap() {
            assert!(line["text"].as_str().unwrap().contains("an unknown time"));
        }
    }
}

#[test]
fn credentials_at_twenty_nine_and_two_days_give_one_line_each_and_one_at_thirty_one_none() {
    let day = 86_400.0;
    let date = |d: f64| {
        let at = (NOW + d * day) as i64;
        format!("{}T{:02}:{:02}:00Z", brief_days::date(at.div_euclid(86_400)), at.rem_euclid(86_400) / 3600, at.rem_euclid(3600) / 60)
    };
    let text = format!(
        "[[expiry]]\nname = \"viewer-token\"\nkind = \"token\"\nexpires = \"{}\"\n\
         [[expiry]]\nname = \"gateway-key\"\nkind = \"credential\"\nexpires = \"{}\"\n\
         [[expiry]]\nname = \"far-cert\"\nkind = \"certificate\"\nexpires = \"{}\"\n",
        date(29.5),
        date(2.5),
        date(31.5)
    );
    let out = Watch::new(&section(&text)).look(&json!({}), NOW);
    assert_eq!(
        codes(&out),
        vec![("expiry_now".to_owned(), "gateway-key".to_owned()), ("expiry_listed".to_owned(), "viewer-token".to_owned())]
    );
    assert_eq!(out["lines"][0]["text"], "The credential gateway-key runs out in 2 day(s).");
    assert_eq!(out["lines"][1]["value"], 29);
    // Still in the calendar, without a level or a line.
    assert_eq!(out["calendar"].as_array().unwrap().len(), 3);
    assert_eq!(out["calendar"][2]["level"], Json::Null);
    assert_eq!(crate::watch_health::freshness_trouble(&out), (0, 0, 1));

    // The collector's own days left join the calendar from its health record.
    let dir = tempfile::tempdir().unwrap();
    let health = file(
        dir.path(),
        "health.json",
        30.0,
        r#"{"schema":"spudguard.feeds-health","collectors":{"store-a":{"credential_days_left":2},"store-b":{"credential_days_left":200}}}"#,
    );
    let text = format!(
        "[[status]]\nname = \"feeds\"\npath = \"{}\"\nmax_age_seconds = 900\ncredentials = \"feeds_collectors\"\n",
        health.display()
    );
    let watch = Watch::new(&section(&text));
    let out = watch.look(&json!({}), NOW);
    assert_eq!(codes(&out), vec![("expiry_now".to_owned(), "feeds.store-a".to_owned())]);
    assert_eq!(out["status"]["feeds"]["collectors"], 2);
    // Read again only when the file changed: the same answer from what was kept.
    assert_eq!(codes(&watch.look(&json!({}), NOW)), codes(&out));
}

#[test]
fn an_overdue_job_gives_one_line_and_one_within_its_grace_none() {
    let dir = tempfile::tempdir().unwrap();
    let late = file(dir.path(), "late", 31.0 * 3_600.0, "");
    let in_grace = file(dir.path(), "in-grace", 29.0 * 3_600.0, "");
    let text = format!(
        "[[job]]\nname = \"manager-backup\"\npath = \"{}\"\nperiod_seconds = 86400\n\
         [[job]]\nname = \"off-vm-pull\"\npath = \"{}\"\nperiod_seconds = 86400\n",
        late.display(),
        in_grace.display()
    );
    let out = Watch::new(&section(&text)).look(&json!({}), NOW);
    assert_eq!(codes(&out), vec![("job_overdue".to_owned(), "manager-backup".to_owned())]);
    assert_eq!(out["jobs"]["off-vm-pull"]["state"], "ran");
    assert_eq!(out["jobs"]["off-vm-pull"]["grace_seconds"], DEFAULT_GRACE_SECONDS);
    assert_eq!(crate::watch_health::freshness_trouble(&out), (0, 1, 0));
}

#[test]
fn the_section_is_checked_strictly() {
    let refused = [
        "[[status]]\nname = \"Bad Name\"\npath = \"/x\"\nmax_age_seconds = 900\n",
        "[[status]]\nname = \"a\"\npath = \"relative\"\nmax_age_seconds = 900\n",
        "[[status]]\nname = \"a\"\npath = \"/x\"\nmax_age_seconds = 10\n",
        "[[status]]\nname = \"a\"\npath = \"/x\"\nmax_age_seconds = 900\ncredentials = \"other\"\n",
        "[[expiry]]\nname = \"a\"\nkind = \"token\"\nexpires = \"2026-02-30\"\n",
        "[[expiry]]\nname = \"a\"\nkind = \"secret\"\nexpires = \"2026-12-11\"\n",
        "[[expiry]]\nname = \"a\"\nkind = \"token\"\nexpires = \"2026-12-11T25:00:00Z\"\n",
        "[[expiry]]\nname = \"a\"\nkind = \"token\"\nexpires = \"2026-12-11\"\n[[expiry]]\nname = \"a\"\nkind = \"token\"\nexpires = \"2026-12-12\"\n",
        "[[job]]\nname = \"a\"\npath = \"/x\"\nperiod_seconds = 60\n",
        "[[job]]\nname = \"a\"\npath = \"/x/../y\"\nperiod_seconds = 86400\n",
        "[[job]]\nname = \"a\"\npath = \"/x\"\nperiod_seconds = 86400\ngrace_seconds = 9999999\n",
    ];
    for text in refused {
        let s: FreshnessSection = toml::from_str(text).unwrap();
        assert!(s.validate().is_err(), "{text}");
    }
    assert!(toml::from_str::<FreshnessSection>("[[job]]\nname = \"a\"\npath = \"/x\"\nperiod_seconds = 86400\nextra = 1\n").is_err());
    assert_eq!(parse_expires("2026-12-11T11:13:00Z"), Some(brief_days::parse_date("2026-12-11").unwrap() * 86_400 + 11 * 3600 + 13 * 60));
    assert_eq!(parse_expires("2026-12-11"), Some(brief_days::parse_date("2026-12-11").unwrap() * 86_400));
    assert_eq!((level(-1), level(0), level(3), level(4), level(14), level(15), level(30), level(31)),
        (Some("expired"), Some("now"), Some("now"), Some("warning"), Some("warning"), Some("listed"), Some("listed"), None));
}

/// The commented block of `rust/site.example.toml` between its markers, uncommented.
pub(crate) fn example_block(begin: &str, end: &str) -> String {
    let text = crate::site::testing::EXAMPLE_TOML;
    let from = text.find(begin).unwrap() + begin.len();
    let to = text.find(end).unwrap();
    text[from..to].lines().map(|l| l.strip_prefix("# ").or_else(|| l.strip_prefix('#')).unwrap_or(l)).collect::<Vec<_>>().join("\n")
}

#[test]
fn the_documented_example_parses_into_a_site() {
    let block = example_block("# BEGIN freshness example", "# END freshness example");
    let site = crate::site::SiteConfig::from_toml_str(&format!("schema = 1\n{block}\n")).unwrap();
    let f = site.freshness();
    assert_eq!((f.status.len(), f.expiry.len(), f.job.len()), (1, 1, 1));
    assert_eq!(f.status[0].credentials.as_deref(), Some("feeds_collectors"));
}
