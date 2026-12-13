//! The offline posture check of `[intel]`: off unless set, custody, secrets, what a report says,
//! and the report on disk.
//!
//! Safe by construction: every document is synthetic and stays in a private temporary directory,
//! addresses are wildcard, loopback or documentation ranges, and every "secret" is made up.
#![forbid(unsafe_code)]
use serde_json::{Value as Json, json};
use spud_intel::{
    IntelError,
    context::Authority,
    posture::Outcome,
    posture_pack::{
        EvidenceState, FindingCode, PACK_SCHEMA, PostureReport, REPORT_SCHEMA, SNAPSHOT_SCHEMA, SecretKind,
        SectionState,
    },
};
use spudd::{
    opt_in_intel::{IntelSection, OfflineIntel},
    opt_in_posture::{OfflinePosture, PostureError, PostureInput, evaluate_offline, write_posture_snapshot_atomic},
    settings_snapshot,
    site::{SiteConfig, testing::EXAMPLE_TOML},
};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
};

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
/// In every made-up secret; must never come out again.
const MARK: &str = "zqxcanaryzqx";

fn hash(c: char) -> String {
    c.to_string().repeat(64)
}
fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}
fn bits(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn pack() -> Json {
    json!({"schema": PACK_SCHEMA, "pack_id": "pack-1", "host_id": "host-a",
        "authored_at": NOW - 10 * DAY, "expires_at": NOW + 100 * DAY, "max_snapshot_age_secs": DAY,
        "listeners": [{"proto": "tcp", "port": 22, "bind": "loopback", "management": true},
                      {"proto": "tcp", "port": 443, "bind": "wildcard"}],
        "configs": [{"id": "sshd", "class": "ssh", "path": "/etc/ssh/sshd_config", "sha256": hash('a')}],
        "containers": [{"id": "dns", "host_network": true}],
        "backup": {"protected": true, "max_age_secs": 7 * DAY}})
}
/// What [`pack`] declares, seen.
fn snapshot() -> Json {
    json!({"schema": SNAPSHOT_SCHEMA, "host_id": "host-a", "retrieved_at": NOW - 600, "expires_at": NOW + DAY,
        "listeners_complete": true,
        "listeners": [{"proto": "tcp", "port": 22, "address": "127.0.0.1"}, {"proto": "tcp", "port": 443, "address": "::"}],
        "configs": [{"path": "/etc/ssh/sshd_config", "sha256": hash('a'), "observed_at": NOW - 700}],
        "containers_complete": true,
        "containers": [{"id": "dns", "privileged": false, "host_network": true, "host_pid": false, "host_ipc": false,
                        "mounts": [{"host_path": "/srv/dns", "writable": true}]}],
        "backup": {"state": "verified", "verified_at": NOW - DAY}})
}
/// [`snapshot`] with a wider bind, a container that is root on the host and a changed file.
fn bad_snapshot() -> Json {
    let mut s = snapshot();
    s["listeners"][0]["address"] = json!("0.0.0.0");
    s["containers"][0]["privileged"] = json!(true);
    s["containers"][0]["mounts"] = json!([{"host_path": "/var/run/docker.sock", "writable": false}]);
    s["configs"][0]["sha256"] = json!(hash('b'));
    s
}

/// A private folder with a pack and a snapshot in it.
struct Files(tempfile::TempDir);
impl Files {
    fn new(pack: &Json, snapshot: &Json) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        mode(tmp.path(), 0o700);
        let files = Self(tmp);
        files.write("pack.json", pack.to_string().as_bytes());
        files.write("snapshot.json", snapshot.to_string().as_bytes());
        files
    }
    fn good() -> Self {
        Self::new(&pack(), &snapshot())
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, bytes).unwrap();
        mode(&path, 0o600);
        path
    }
    fn section(&self) -> IntelSection {
        IntelSection {
            posture_pack: Some(self.path("pack.json")),
            posture_snapshot: Some(self.path("snapshot.json")),
            ..Default::default()
        }
    }
    fn report(&self) -> PostureReport {
        evaluate_offline(&self.section(), NOW).unwrap().expect("configured")
    }
    fn refusal(&self) -> PostureError {
        let error = evaluate_offline(&self.section(), NOW).unwrap_err();
        self.silent(&error);
        error
    }
    /// An error says neither where a file is nor what is in it, in any form of it.
    fn silent(&self, error: &PostureError) {
        let place = self.0.path().to_str().unwrap();
        let short = spudd::Error::from(error.clone());
        for said in [error.to_string(), format!("{error:?}"), short.to_string(), format!("{short:?}")] {
            assert!(!said.contains(place) && !said.contains(MARK) && !said.contains('/'), "{said}");
        }
    }
    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> =
            fs::read_dir(self.0.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }
}

fn site(section: &str) -> Result<SiteConfig, spudd::site::SiteLoadError> {
    SiteConfig::from_toml_str(&format!("{EXAMPLE_TOML}\n{section}"))
}
fn settings(site: &SiteConfig) -> String {
    settings_snapshot::content(&settings_snapshot::snapshot(site, &Default::default())).to_string()
}

// --- off unless set ---------------------------------------------------------------------------

#[test]
fn absent_keys_change_nothing() {
    let plain = site("").unwrap();
    let empty = site("[intel]\n").unwrap();
    for s in [&plain, &empty] {
        assert_eq!(s.intel(), &IntelSection::default());
        assert!(!s.intel().is_configured() && !s.intel().posture_configured());
        assert_eq!(evaluate_offline(s.intel(), NOW), Ok(None));
    }
    assert!(OfflinePosture::open(&IntelSection::default()).unwrap().is_none());
    assert!(!settings(&plain).contains("posture_") && !settings(&plain).contains("Offline posture"));
    // A section with only a threat brief, as an existing site file has it, is what it was.
    let brief = site("[intel]\nthreat_brief_manifest=\"/srv/example/brief.manifest\"\n").unwrap();
    assert!(brief.intel().is_configured() && !brief.intel().posture_configured());
    assert!(!settings(&brief).contains("posture_"));
    assert_eq!(evaluate_offline(brief.intel(), NOW), Ok(None));
}

#[test]
fn the_keys_alone_make_the_manager_read_nothing_and_are_named_without_a_path() {
    let s = site(
        "[intel]\nposture_pack=\"/srv/example/secret-place/p.json\"\nposture_snapshot=\"/srv/example/secret-place/s.json\"\n",
    )
    .unwrap();
    assert!(s.intel().posture_configured() && !s.intel().is_configured());
    assert!(OfflineIntel::open(s.intel(), NOW).is_none(), "the live manager's part of [intel] stays off");
    let written = settings(&s);
    for key in ["[intel] posture_pack", "[intel] posture_snapshot", "\"configured\""] {
        assert!(written.contains(key), "{key}");
    }
    assert!(!written.contains("secret-place") && !written.contains("p.json"));
    // One key alone is listed alone, and gives no report.
    let half = site("[intel]\nposture_pack=\"/srv/example/p.json\"\n").unwrap();
    assert!(settings(&half).contains("[intel] posture_pack") && !settings(&half).contains("[intel] posture_snapshot"));
}

#[test]
fn the_keys_are_strict() {
    for key in ["posture_pack", "posture_snapshot"] {
        for (path, why) in [
            ("pack.json", "absolute_path_required"),
            ("", "absolute_path_required"),
            (&*format!("/{}", "x".repeat(1024)), "absolute_path_required"),
            ("/srv/example/../pack.json", "parent_directory_refused"),
            ("/srv/example/..", "parent_directory_refused"),
            ("/", "file_name_required"),
        ] {
            let error = site(&format!("[intel]\n{key}={path:?}\n")).unwrap_err();
            assert_eq!(error.code, "site_config_invalid");
            assert_eq!(error.detail.unwrap(), format!("intel.{key}: {why}"));
        }
        assert_eq!(site(&format!("[intel]\n{key}=1\n")).unwrap_err().code, "site_config_parse");
    }
    let same = "[intel]\nposture_pack=\"/srv/example/p\"\nposture_snapshot=\"/srv/example/p\"\n";
    assert_eq!(site(same).unwrap_err().detail.unwrap(), "intel.posture_snapshot: same_file");
    assert_eq!(site("[intel]\nposture=\"/srv/example/p\"\n").unwrap_err().code, "site_config_parse");
}

#[test]
fn one_key_without_the_other_is_refused() {
    let f = Files::good();
    let pack = IntelSection { posture_pack: Some(f.path("pack.json")), ..Default::default() };
    assert_eq!(evaluate_offline(&pack, NOW), Err(PostureError::NotConfigured(PostureInput::Snapshot)));
    let snapshot = IntelSection { posture_snapshot: Some(f.path("snapshot.json")), ..Default::default() };
    assert_eq!(evaluate_offline(&snapshot, NOW), Err(PostureError::NotConfigured(PostureInput::Pack)));
}

// --- custody ------------------------------------------------------------------------------------

#[test]
fn a_file_out_of_custody_is_refused() {
    use PostureInput::{Pack, Snapshot};
    for (name, input) in [("pack.json", Pack), ("snapshot.json", Snapshot)] {
        let custody = |code| PostureError::Custody(input, code);
        for bits in [0o644, 0o640, 0o604, 0o660, 0o606] {
            let f = Files::good();
            mode(&f.path(name), bits);
            assert_eq!(f.refusal(), custody("file_permissions"), "{name} {bits:o}");
        }
        // Never through a link, of either kind.
        for hard in [false, true] {
            let f = Files::good();
            let real = f.path("real");
            fs::rename(f.path(name), &real).unwrap();
            if hard { fs::hard_link(&real, f.path(name)) } else { symlink(&real, f.path(name)) }.unwrap();
            assert_eq!(f.refusal(), custody(if hard { "file_hard_linked" } else { "symbolic_path_refused" }));
        }
        let f = Files::good();
        fs::remove_file(f.path(name)).unwrap();
        assert_eq!(f.refusal(), custody("db_missing"));
        fs::create_dir(f.path(name)).unwrap();
        assert_eq!(f.refusal(), custody("not_regular_file"));
        fs::remove_dir(f.path(name)).unwrap();
        assert!(Command::new("mkfifo").arg(f.path(name)).status().unwrap().success());
        mode(&f.path(name), 0o600);
        assert_eq!(f.refusal(), custody("not_regular_file"), "and does not wait for a writer");
        // Too large for what it is.
        let f = Files::good();
        f.write(name, &vec![b' '; 128 * 1024 + 1]);
        assert_eq!(f.refusal(), custody("file_too_large"));
    }
    for bits in [0o750, 0o705, 0o755] {
        let f = Files::good();
        mode(f.0.path(), bits);
        let error = f.refusal();
        mode(f.0.path(), 0o700);
        assert_eq!(error, PostureError::Custody(Pack, "directory_permissions"), "{bits:o}");
    }
    // The folder is itself no link.
    let f = Files::good();
    let around = tempfile::tempdir().unwrap();
    let link = around.path().join("link");
    symlink(f.0.path(), &link).unwrap();
    let mut section = f.section();
    section.posture_pack = Some(link.join("pack.json"));
    assert_eq!(evaluate_offline(&section, NOW), Err(PostureError::Custody(Pack, "symbolic_path_refused")));
    // A section that did not come from the site file is held to the same form.
    section.posture_pack = Some(f.path("x").join("..").join("pack.json"));
    assert_eq!(evaluate_offline(&section, NOW), Err(PostureError::Section));
}

// --- content ------------------------------------------------------------------------------------

#[test]
fn a_secret_is_refused_and_never_said_again() {
    let pem = format!("-----BEGIN OPENSSH PRIVATE KEY-----{MARK}");
    let cases: [(Json, SecretKind); 6] = [
        (json!(pem), SecretKind::PrivateKey),
        (json!(format!("Authorization: Bearer {MARK}")), SecretKind::AuthorizationHeader),
        (json!(format!("https://example.test/{MARK}")), SecretKind::Url),
        (json!(format!("API_KEY={MARK}")), SecretKind::Environment),
        (json!(format!("ghp_{MARK}")), SecretKind::CredentialToken),
        (json!({"password": MARK}), SecretKind::CredentialField),
    ];
    for (secret, kind) in cases {
        for input in [PostureInput::Pack, PostureInput::Snapshot] {
            let (mut p, mut s) = (pack(), snapshot());
            (if input == PostureInput::Pack { &mut p } else { &mut s })["note"] = secret.clone();
            let f = Files::new(&p, &s);
            let error = f.refusal();
            assert_eq!(error, PostureError::Refused(input, IntelError::SecretBearing(kind)));
            assert_eq!(error.code(), "secret_bearing_input");
            assert_eq!(error.to_string(), format!("intel.{}: secret_bearing_input:{kind}", input.key()));
            assert_eq!(f.names(), ["pack.json", "snapshot.json"], "nothing was written");
        }
    }
    // The hash of a file that is itself a secret.
    let mut s = snapshot();
    s["configs"][0]["path"] = json!("/etc/shadow");
    let error = Files::new(&pack(), &s).refusal();
    assert_eq!(
        error,
        PostureError::Refused(PostureInput::Snapshot, IntelError::SecretBearing(SecretKind::SecretFile))
    );
}

#[test]
fn a_malformed_or_foreign_document_is_refused() {
    let code = |pack: &Json, snapshot: &Json| Files::new(pack, snapshot).refusal().code();
    let mut p = pack();
    p["unknown"] = json!(MARK);
    assert_eq!(code(&p, &snapshot()), "invalid_schema");
    assert_eq!(code(&json!([]), &snapshot()), "invalid_schema");
    // Each in the other's place.
    assert!(matches!(Files::new(&snapshot(), &pack()).refusal(), PostureError::Refused(PostureInput::Pack, _)));
    let mut s = snapshot();
    s["host_id"] = json!("host-b");
    let error = Files::new(&pack(), &s).refusal();
    assert!(matches!(error, PostureError::Report(_)));
    assert_eq!(error.code(), "posture_pack_host_mismatch");
    let mut s = snapshot();
    s["retrieved_at"] = json!(NOW + 3600);
    assert_eq!(code(&pack(), &s), "timestamp_future");
}

#[test]
fn a_host_as_declared_passes_without_any_authority() {
    let report = Files::good().report();
    assert_eq!((report.outcome, report.evidence), (Outcome::Pass, EvidenceState::Fresh));
    assert_eq!((report.schema, report.authority), (REPORT_SCHEMA, Authority::None));
    assert!(report.findings.is_empty());
    assert_eq!(report.sections.management_paths, SectionState::NotDeclared);
}

#[test]
fn a_wider_bind_a_root_container_and_a_changed_file_are_found() {
    let f = Files::new(&pack(), &bad_snapshot());
    let report = f.report();
    assert_eq!((report.outcome, report.evidence), (Outcome::Violation, EvidenceState::Fresh));
    assert_eq!(report.authority, Authority::None);
    let found: Vec<_> = report.findings.iter().map(|f| (f.code, f.subject.as_str())).collect();
    assert_eq!(
        found,
        [
            (FindingCode::ContainerPrivileged, "container:dns"),
            (FindingCode::ContainerDaemonSocket, "container:dns"),
            (FindingCode::UnexpectedBind, "tcp/22:wildcard"),
            (FindingCode::ExposedManagementPort, "tcp/22:wildcard"),
            (FindingCode::ConfigDrift, "config:ssh:sshd"),
        ]
    );
    let sections = &report.sections;
    for state in [sections.listeners, sections.configs, sections.containers] {
        assert_eq!(state, SectionState::Violation);
    }
    assert_eq!(sections.backup, SectionState::Pass);
    // A comparison reads and nothing more.
    assert_eq!(f.names(), ["pack.json", "snapshot.json"]);
}

#[test]
fn old_evidence_is_a_report_that_says_so_and_never_passes() {
    let f = Files::new(&pack(), &bad_snapshot());
    let held = OfflinePosture::open(&f.section()).unwrap().unwrap();
    // The same held files, asked again later.
    assert_eq!(held.evaluate(NOW).unwrap(), f.report());
    let expired = held.evaluate(NOW + DAY).unwrap();
    assert_eq!((expired.outcome, expired.evidence), (Outcome::Unknown, EvidenceState::Expired));
    let found: Vec<_> = expired.findings.iter().map(|f| f.code).collect();
    assert_eq!(found, [FindingCode::SnapshotExpired], "nothing else was compared");
    let both = held.evaluate(NOW + 101 * DAY).unwrap();
    assert!(both.findings.iter().any(|f| f.code == FindingCode::PackExpired));

    // Past the owner's own limit but not expired: compared, and even a match does not pass.
    let mut s = snapshot();
    s["expires_at"] = json!(NOW + 10 * DAY);
    let held = OfflinePosture::open(&Files::new(&pack(), &s).section()).unwrap().unwrap();
    let stale = held.evaluate(NOW + DAY).unwrap();
    assert_eq!((stale.outcome, stale.evidence), (Outcome::Unknown, EvidenceState::Stale));
    for report in [expired, both, stale] {
        assert_eq!(report.authority, Authority::None);
    }
}

// --- the report on disk -------------------------------------------------------------------------

#[test]
fn a_report_is_written_whole_private_and_canonical() {
    let f = Files::new(&pack(), &bad_snapshot());
    let out = f.path("posture.json");
    let report = f.report();
    write_posture_snapshot_atomic(&out, &report).unwrap();
    assert_eq!(bits(&out), 0o600);
    assert_eq!(f.names(), ["pack.json", "posture.json", "snapshot.json"], "no temporary file is left");
    let bytes = fs::read(&out).unwrap();
    assert_eq!(bytes, report.to_canonical_json().unwrap());
    assert_eq!(PostureReport::parse(&bytes).unwrap(), report);
    let read: Json = serde_json::from_slice(&bytes).unwrap();
    assert_eq!((&read["schema"], &read["authority"]), (&json!("spudguard.posture-pack.v1"), &json!("none")));
    // No digest, address or path of the host is in it.
    let text = String::from_utf8(bytes.clone()).unwrap();
    for hidden in [&*hash('a'), &hash('b'), "0.0.0.0", "/etc/ssh", "docker.sock", f.0.path().to_str().unwrap()] {
        assert!(!text.contains(hidden), "{hidden}");
    }
    // Written again: the same bytes. A later report takes its place.
    write_posture_snapshot_atomic(&out, &report).unwrap();
    assert_eq!(fs::read(&out).unwrap(), bytes);
    let later = evaluate_offline(&f.section(), NOW + DAY).unwrap().unwrap();
    write_posture_snapshot_atomic(&out, &later).unwrap();
    assert_eq!(PostureReport::parse(&fs::read(&out).unwrap()).unwrap(), later);
    assert_eq!(bits(&out), 0o600);
}

#[test]
fn a_report_is_never_put_where_it_should_not_be() {
    let f = Files::good();
    let report = f.report();
    let refused = |path: &Path| {
        let error = write_posture_snapshot_atomic(path, &report).unwrap_err();
        f.silent(&error);
        let PostureError::Output(code) = error else { panic!("{error:?}") };
        code
    };
    // Over nothing but an older report: not over the pack it was made from, nor anything else.
    let before = fs::read(f.path("pack.json")).unwrap();
    assert_eq!(refused(&f.path("pack.json")), "posture_output_not_a_report");
    assert_eq!(fs::read(f.path("pack.json")).unwrap(), before);
    let big = f.write("big", &vec![b'x'; 64 * 1024 + 1]);
    assert_eq!(refused(&big), "posture_output_not_a_report");
    fs::remove_file(big).unwrap();

    assert_eq!(refused(Path::new("posture.json")), "absolute_path_required");
    assert_eq!(refused(&f.path("x").join("..").join("posture.json")), "parent_directory_refused");
    // No folder is made, and none but a private one is used.
    assert_eq!(refused(&f.path("missing").join("posture.json")), "db_missing");
    assert!(!f.path("missing").exists());
    mode(f.0.path(), 0o755);
    assert_eq!(refused(&f.path("posture.json")), "directory_permissions");
    mode(f.0.path(), 0o700);

    // Not through a link, dangling or not, and not over a file others can read.
    let out = f.path("posture.json");
    for target in ["nowhere", "pack.json"] {
        symlink(f.path(target), &out).unwrap();
        assert_eq!(refused(&out), "symbolic_path_refused");
        fs::remove_file(&out).unwrap();
    }
    assert!(!f.path("nowhere").exists());
    write_posture_snapshot_atomic(&out, &report).unwrap();
    mode(&out, 0o644);
    assert_eq!(refused(&out), "file_permissions");
    fs::remove_file(&out).unwrap();

    // A report changed by hand until it contradicts itself is not written.
    let mut lying = Files::new(&pack(), &bad_snapshot()).report();
    lying.outcome = Outcome::Pass;
    let error = write_posture_snapshot_atomic(&out, &lying).unwrap_err();
    assert_eq!(error.code(), "bad_posture_pack_report");
    assert_eq!(f.names(), ["pack.json", "snapshot.json"]);
}
