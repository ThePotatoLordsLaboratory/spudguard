//! Repository check: the public tree must hold no lab data.
//!
//! SpudGuard is a public open-source project. Anything that names the owner's real
//! machines, accounts, addresses, key fingerprints or install paths lives in the
//! private site file (`private/site/spudguard-site.toml`), never in `rust/`.
//! Each operator supplies their own file; `rust/site.example.toml` documents the format.
//!
//! Two layers:
//!
//! 1. **Generic, always on.** Private-range IPv4 addresses (RFC 1918), MAC addresses and
//!    `/home/<user>` paths are refused unless they match a tiny, explicit allowlist of
//!    example or reserved-range values. Documentation ranges (RFC 5737 `192.0.2.0/24`,
//!    `198.51.100.0/24`, `203.0.113.0/24`, RFC 3849 `2001:db8::/32`) and `example.test`
//!    names are not private ranges and always pass.
//! 2. **Owner patterns, when present.** `private/site/forbidden-patterns.txt` (one pattern
//!    per line; `#` comments; bare words match case-insensitively on word boundaries;
//!    `re:` prefix for a regex) plus the identifying string values of
//!    `private/site/spudguard-site.toml` are refused anywhere in the public tree.
//!    Set `SPUDGUARD_SITE_DIR` to read them from elsewhere and
//!    `SPUDGUARD_REQUIRE_PRIVATE_PATTERNS=1` to fail (instead of warn) when they are absent.
//!    `SPUDGUARD_SCAN_PENDING=1` also scans the crates listed in `PENDING_CRATES`.
//!
//! Findings print `file:line` and a pattern class, never the matched text, so a failing
//! run does not copy lab data into logs.
#![forbid(unsafe_code)]

use regex::{Regex, RegexSet, RegexSetBuilder};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Directories (relative to the repository root) that become the public release.
const PUBLIC_ROOTS: &[&str] = &["rust", "README.md"];
/// Never scanned: build output and VCS data.
const SKIP_DIRS: &[&str] = &["target", ".git", "__pycache__"];
/// Crates another change set is still cleaning. They are NOT scanned yet; the test says so on
/// stderr. Empty this list as each crate is finished, so the check covers the whole tree.
const PENDING_CRATES: &[&str] = &[];
/// Largest file scanned (bytes).
const MAX_FILE: u64 = 8 * 1024 * 1024;

/// Private-range addresses that are legitimate in generic code: the network addresses of
/// the three RFC 1918 blocks, used by special-use / bogon list definitions.
const ALLOWED_PRIVATE_IPS: &[&str] = &["10.0.0.0", "172.16.0.0", "192.168.0.0"];
/// MAC addresses and prefixes that are examples: all-zero, broadcast, the RFC 7042
/// documentation blocks, the conventional `aa:bb:cc` / `de:ad:be:ef` placeholders and the
/// exact locally administered blocks this tree's fixtures use. `02:00:` as a whole is not
/// allowed: a real locally administered address starts the same way. Keep this list equal to
/// the one in `export_public_repo.py`.
const ALLOWED_MAC_PREFIXES: &[&str] = &[
    "00:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
    "aa:bb:cc:",
    "de:ad:be:ef:",
    "00:00:5e:00:53:",
    "01:00:5e:90:10:",
    "02:00:5e:00:53:",
    "02:00:5e:10:00:",
    "02:00:5e:10:53:",
    "02:00:00:00:00:",
    "02:00:00:00:01:",
    "02:00:00:00:07:27",
    "02:00:00:00:ab:01",
    "02:00:00:00:ff:01",
    "02:00:00:aa:bb:",
];
/// Home-directory names that are examples or conventional fixture users.
const ALLOWED_HOME_NAMES: &[&str] = &["example", "user", "you", "name", "alice", ".."];

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Finding {
    file: String,
    line: usize,
    class: String,
}

struct Generic {
    ipv4: Regex,
    mac: Regex,
    home: Regex,
}

impl Generic {
    fn new() -> Self {
        Self {
            ipv4: Regex::new(
                r"(?:^|[^0-9.])((?:10\.\d{1,3}\.\d{1,3}\.\d{1,3})|(?:192\.168\.\d{1,3}\.\d{1,3})|(?:172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}))(?:$|[^0-9.]|\.(?:$|[^0-9]))",
            )
            .expect("static regex"),
            mac: Regex::new(r"(?i)(?:^|[^0-9a-f:])((?:[0-9a-f]{2}:){5}[0-9a-f]{2})(?:$|[^0-9a-f:])").expect("static regex"),
            home: Regex::new(r"/(?:home|Users)/([A-Za-z0-9._-]+)").expect("static regex"),
        }
    }

    fn classes(&self, line: &str) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.ipv4.captures_iter(line).any(|c| !ALLOWED_PRIVATE_IPS.contains(&&c[1])) {
            out.push("generic:private-ipv4");
        }
        if self.mac.captures_iter(line).any(|c| {
            let mac = c[1].to_ascii_lowercase();
            !ALLOWED_MAC_PREFIXES.iter().any(|p| mac.starts_with(p))
        }) {
            out.push("generic:mac-address");
        }
        if self.home.captures_iter(line).any(|c| !ALLOWED_HOME_NAMES.contains(&&c[1])) {
            out.push("generic:home-path");
        }
        out
    }
}

/// The owner's patterns, compiled once as a set (one pass per line).
struct Owner {
    set: RegexSet,
}

/// Turn pattern specs (word-bounded literals or `re:` regexes) into a case-insensitive set.
/// Specs that do not compile are dropped.
fn compile_owner(specs: &[String]) -> Owner {
    let patterns: Vec<String> = specs
        .iter()
        .filter_map(|spec| {
            let pattern = match spec.strip_prefix("re:") {
                Some(re) => re.to_owned(),
                None => format!(r"(?:^|[^A-Za-z0-9]){}(?:$|[^A-Za-z0-9])", regex::escape(spec)),
            };
            Regex::new(&pattern).ok().map(|_| pattern)
        })
        .collect();
    let set = RegexSetBuilder::new(&patterns)
        .case_insensitive(true)
        .size_limit(256 << 20)
        .build()
        .unwrap_or_else(|_| RegexSet::empty());
    Owner { set }
}

/// String leaves of the site file that identify the installation. Role words, command-family
/// names and descriptive prose are not identifying; the owner lists those distinctive words in
/// `forbidden-patterns.txt` instead.
fn identifying_values(site: &toml::Value) -> BTreeSet<String> {
    const SKIP_PATHS: &[&str] = &[
        "routine.audit_host.families",
        "routine.audit_host.savelog_names",
        "flow.network.name",
        "console.desk_target.label",
        "console.desk_target.scope",
    ];
    fn walk(v: &toml::Value, path: &str, out: &mut BTreeSet<String>) {
        if path.starts_with("console.facts") || SKIP_PATHS.contains(&path) {
            return;
        }
        match v {
            toml::Value::String(s) => {
                let distinctive =
                    s.len() >= 7 && s.chars().any(|c| matches!(c, '.' | ':' | '/' | '-') || c.is_ascii_digit());
                if distinctive {
                    out.insert(s.clone());
                }
            }
            toml::Value::Array(a) => a.iter().for_each(|x| walk(x, path, out)),
            toml::Value::Table(t) => {
                for (k, x) in t {
                    let child = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                    walk(x, &child, out);
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk(site, "", &mut out);
    out
}

/// Load owner patterns from a private site directory, if it has any.
fn load_owner_patterns(dir: &Path) -> Option<Owner> {
    let mut specs: Vec<String> = Vec::new();
    let mut found = false;
    if let Ok(text) = fs::read_to_string(dir.join("forbidden-patterns.txt")) {
        found = true;
        specs.extend(text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_owned));
    }
    if let Ok(text) = fs::read_to_string(dir.join("spudguard-site.toml")) {
        found = true;
        if let Ok(value) = toml::from_str::<toml::Table>(&text) {
            specs.extend(identifying_values(&toml::Value::Table(value)));
        }
    }
    found.then(|| compile_owner(&specs))
}

fn repo_root() -> PathBuf {
    // crates/spud-core -> crates -> rust -> repository root.
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn is_pending(path: &Path, root: &Path) -> bool {
    if std::env::var_os("SPUDGUARD_SCAN_PENDING").is_some() {
        return false;
    }
    let rel = path.strip_prefix(root).unwrap_or(path);
    let parts: Vec<_> = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    parts.len() >= 3 && parts[0] == "rust" && parts[1] == "crates" && PENDING_CRATES.contains(&parts[2].as_str())
}

fn collect(root: &Path, path: &Path, out: &mut Vec<PathBuf>) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.is_dir() {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if SKIP_DIRS.contains(&name.as_str()) || is_pending(path, root) {
            return;
        }
        if let Ok(rd) = fs::read_dir(path) {
            let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            for e in entries {
                collect(root, &e, out);
            }
        }
    } else if meta.is_file() && meta.len() <= MAX_FILE {
        out.push(path.to_owned());
    }
}

fn public_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for r in PUBLIC_ROOTS {
        collect(root, &root.join(r), &mut files);
    }
    files
}

fn scan_text(rel: &str, text: &str, generic: &Generic, owner: &Owner, out: &mut Vec<Finding>) {
    for (i, line) in text.lines().enumerate() {
        for class in generic.classes(line) {
            out.push(Finding { file: rel.to_owned(), line: i + 1, class: class.to_owned() });
        }
        for n in owner.set.matches(line).iter() {
            out.push(Finding { file: rel.to_owned(), line: i + 1, class: format!("owner-pattern#{n}") });
        }
    }
}

fn scan_tree(root: &Path, owner: &Owner) -> Vec<Finding> {
    let generic = Generic::new();
    let mut findings = Vec::new();
    for file in public_files(root) {
        let Ok(bytes) = fs::read(&file) else { continue };
        if bytes.contains(&0) {
            continue; // binary
        }
        let text = String::from_utf8_lossy(&bytes);
        let rel = file.strip_prefix(root).unwrap_or(&file).to_string_lossy().into_owned();
        scan_text(&rel, &text, &generic, owner, &mut findings);
        // File names can carry lab data too.
        scan_text(&rel, &rel, &generic, owner, &mut findings);
    }
    findings.sort();
    findings.dedup();
    findings
}

#[test]
fn no_lab_data_in_public_tree() {
    let root = repo_root();
    assert!(root.join("rust").is_dir(), "repository layout changed: rust/ not found");
    let site_dir =
        std::env::var_os("SPUDGUARD_SITE_DIR").map(PathBuf::from).unwrap_or_else(|| root.join("private/site"));
    let owner = load_owner_patterns(&site_dir);
    if owner.is_none() {
        let msg = "owner patterns not available (no private/site); generic check only";
        assert!(std::env::var_os("SPUDGUARD_REQUIRE_PRIVATE_PATTERNS").is_none(), "{msg}");
        eprintln!("no_lab_data_in_public_tree: {msg}");
    }
    if !PENDING_CRATES.is_empty() && std::env::var_os("SPUDGUARD_SCAN_PENDING").is_none() {
        eprintln!("no_lab_data_in_public_tree: NOT SCANNED (pending cleanup elsewhere): {}", PENDING_CRATES.join(", "));
    }
    let findings = scan_tree(&root, &owner.unwrap_or_else(|| compile_owner(&[])));
    if !findings.is_empty() {
        let mut report =
            format!("{} lab-data finding(s) in the public tree (matched text withheld):\n", findings.len());
        let mut per_file: std::collections::BTreeMap<&str, usize> = Default::default();
        for f in &findings {
            *per_file.entry(f.file.as_str()).or_default() += 1;
        }
        report.push_str("per file:\n");
        for (file, n) in &per_file {
            report.push_str(&format!("  {n:5}  {file}\n"));
        }
        report.push_str("first findings:\n");
        for f in findings.iter().take(200) {
            report.push_str(&format!("  {}:{}  [{}]\n", f.file, f.line, f.class));
        }
        panic!("{report}");
    }
}

// ---------------------------------------------------------------- the checker itself

fn octets(a: u8, b: u8, c: u8, d: u8) -> String {
    format!("{a}.{b}.{c}.{d}")
}

fn generic_classes(line: &str) -> Vec<&'static str> {
    Generic::new().classes(line)
}

#[test]
fn generic_check_flags_private_ranges_macs_and_home_paths() {
    for ip in [octets(10, 1, 2, 3), octets(192, 168, 0, 7), octets(172, 16, 5, 5), octets(172, 31, 255, 1)] {
        assert_eq!(generic_classes(&format!("addr = \"{ip}\"")), ["generic:private-ipv4"], "{ip}");
        assert_eq!(generic_classes(&format!("{ip}/24")), ["generic:private-ipv4"], "{ip}");
    }
    assert_eq!(
        generic_classes(&format!("mac {} x", ["8a", "1b", "2c", "3d", "4e", "5f"].join(":"))),
        ["generic:mac-address"]
    );
    // A locally administered address outside the fixture blocks is not an example value.
    for mac in [["02", "00", "c0", "ff", "ee", "01"], ["02", "00", "00", "00", "07", "28"]] {
        assert_eq!(generic_classes(&format!("mac {} x", mac.join(":"))), ["generic:mac-address"]);
    }
    assert_eq!(generic_classes(&format!("ROOT=/home/{}/project", "somebody")), ["generic:home-path"]);
    assert_eq!(generic_classes(&format!("/Users/{}/x", "somebody")), ["generic:home-path"]);
}

#[test]
fn generic_check_allows_documentation_values_and_reserved_ranges() {
    for ok in [
        octets(192, 0, 2, 10),
        octets(198, 51, 100, 7),
        octets(203, 0, 113, 9),
        octets(172, 32, 0, 1),
        octets(172, 15, 0, 1),
        octets(100, 64, 0, 1),
        octets(8, 8, 8, 8),
        octets(10, 0, 0, 0),
        octets(172, 16, 0, 0),
        octets(192, 168, 0, 0),
        "2001:db8::1".to_owned(),
        "host-1.example.test".to_owned(),
        "02:00:5e:00:53:01".to_owned(),
        "aa:bb:cc:00:00:01".to_owned(),
        "de:ad:be:ef:00:09".to_owned(),
        "00:00:00:00:00:00".to_owned(),
        "/home/example/x".to_owned(),
        "version 1.2.3.4567".to_owned(),
        "$SPUDGUARD_ROOT/rust".to_owned(),
    ] {
        assert!(generic_classes(&ok).is_empty(), "{ok}");
    }
    // Longer dotted runs are not addresses.
    assert!(generic_classes(&format!("v{}.9", octets(10, 1, 2, 3))).is_empty());
}

#[test]
fn owner_patterns_load_from_the_site_dir_and_match_on_word_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("forbidden-patterns.txt"), "# comment\n\nrealhost01\nre:real-[0-9]+\n").unwrap();
    fs::write(
        dir.path().join("spudguard-site.toml"),
        "schema = 1\n[collector]\nid = \"real-collector.invalid\"\n[[flow.network]]\nname = \"Servers\"\ncidr = \"203.0.113.0/25\"\n[[routine.audit_host]]\nfamilies = [\"sysstat_sa1\"]\n",
    )
    .unwrap();
    let owner = load_owner_patterns(dir.path()).expect("patterns");
    let generic = Generic::new();
    let hit = |line: &str| {
        let mut out = Vec::new();
        scan_text("f", line, &generic, &owner, &mut out);
        !out.is_empty()
    };
    assert!(hit("ssh RealHost01 now"));
    assert!(hit("host=realhost01."));
    assert!(!hit("realhost011"));
    assert!(!hit("myrealhost01"));
    assert!(hit("see real-42 here"));
    assert!(hit("collector real-collector.invalid"));
    assert!(hit("net 203.0.113.0/25"));
    assert!(!hit("role Servers and sysstat_sa1"), "role words and command families are not identifying");
    assert!(load_owner_patterns(&dir.path().join("missing")).is_none());
}

#[test]
fn findings_withhold_the_matched_text() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("rust/src")).unwrap();
    let secret = format!("secret-host-{}", 77);
    fs::write(
        dir.path().join("rust/src/a.rs"),
        format!("let a = \"{secret}\";\nlet b = \"{}\";\n", octets(10, 9, 8, 7)),
    )
    .unwrap();
    let owner = compile_owner(std::slice::from_ref(&secret));
    let findings = scan_tree(dir.path(), &owner);
    assert_eq!(findings.len(), 2);
    let rendered = format!("{findings:?}");
    assert!(!rendered.contains(&secret) && !rendered.contains(&octets(10, 9, 8, 7)));
    // All crates are scanned; build output is skipped.
    fs::create_dir_all(dir.path().join("rust/crates/spud-execd")).unwrap();
    fs::write(dir.path().join("rust/crates/spud-execd/x.rs"), &secret).unwrap();
    fs::create_dir_all(dir.path().join("rust/target/debug")).unwrap();
    fs::write(dir.path().join("rust/target/debug/y.txt"), &secret).unwrap();
    assert_eq!(scan_tree(dir.path(), &owner).len(), 3);
}
