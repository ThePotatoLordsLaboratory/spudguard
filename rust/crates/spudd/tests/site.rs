//! Site configuration loading: strict validation, private permissions and fail-closed defaults.
#![forbid(unsafe_code)]
use spudd::site::{SiteConfig, testing::EXAMPLE_TOML};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command};

fn private_dir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let site = dir.path().join("site");
    fs::create_dir(&site).unwrap();
    fs::set_permissions(&site, fs::Permissions::from_mode(0o700)).unwrap();
    (dir, site)
}

fn write(path: &std::path::Path, text: &str, mode: u32) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn example_site_parses_and_configures_every_section() {
    let site = SiteConfig::from_toml_str(EXAMPLE_TOML).unwrap();
    assert!(site.is_configured());
    assert_eq!(site.collector_id(), "collector.example.test");
    assert_eq!(site.routine().rules().session.len(), 3);
    assert_eq!(site.detect_routine().rules().audit_host.len(), 3);
    assert_eq!(site.flow().network.len(), 7);
    assert!(site.flow().detector_config().is_ok());
    assert!(site.console().desk_target.is_some());
    assert!(!site.console_config().facts.monitored_host.is_empty());
}

#[test]
fn default_site_binds_nothing() {
    let site = SiteConfig::unconfigured();
    assert!(!site.is_configured());
    assert!(site.routine().rules().session.is_empty());
    assert!(!site.routine().applies_to(""));
    assert!(site.flow().network.is_empty() && site.flow().admins.is_empty());
    assert!(site.console().desk_target.is_none());
    assert!(site.console_config().desk_target.is_none());
}

#[test]
fn load_requires_private_modes() {
    let (_d, dir) = private_dir();
    let file = dir.join("spudguard-site.toml");
    write(&file, EXAMPLE_TOML, 0o600);
    assert!(SiteConfig::load(&file).is_ok());
    for mode in [0o640, 0o644, 0o604] {
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(SiteConfig::load(&file).unwrap_err().code, "site_config_permissions", "{mode:o}");
    }
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(SiteConfig::load(&file).unwrap_err().code, "site_config_permissions");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(SiteConfig::load(&dir.join("missing.toml")).unwrap_err().code, "site_config_unreadable");
    let link = dir.join("link.toml");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert_eq!(SiteConfig::load(&link).unwrap_err().code, "site_config_unreadable");
}

#[test]
fn load_opens_the_site_file_itself_and_never_follows_a_link() {
    let (_d, dir) = private_dir();
    let real = dir.join("real.toml");
    write(&real, EXAMPLE_TOML, 0o600);
    // A symbolic link in place of the site file is refused, even to a file that would load.
    let file = dir.join("spudguard-site.toml");
    std::os::unix::fs::symlink(&real, &file).unwrap();
    assert_eq!(SiteConfig::load(&file).unwrap_err().code, "site_config_unreadable");
    fs::remove_file(&file).unwrap();
    // A FIFO in its place is refused without blocking.
    let made = Command::new("mkfifo").arg(&file).status().unwrap();
    assert!(made.success());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(SiteConfig::load(&file).unwrap_err().code, "site_config_unreadable");
    fs::remove_file(&file).unwrap();
    // Today's rules have no single-link requirement, so a hard-linked site file still loads.
    fs::hard_link(&real, &file).unwrap();
    assert!(SiteConfig::load(&file).is_ok());
}

#[test]
fn invalid_values_are_refused_naming_the_field_but_not_the_value() {
    let bad = |from: &str, to: &str| {
        let text = EXAMPLE_TOML.replacen(from, to, 1);
        assert_ne!(text, EXAMPLE_TOML, "{from}");
        SiteConfig::from_toml_str(&text).unwrap_err()
    };
    let e = bad("source_ip = \"192.0.2.89\"", "source_ip = \"192.0.2.089\"");
    assert_eq!(e.code, "site_config_invalid");
    let detail = e.detail.unwrap();
    assert!(detail.contains("routine.session") && detail.contains("invalid_ip"), "{detail}");
    assert!(!detail.contains("089"));
    assert!(bad("schema = 1", "schema = 2").detail.unwrap().contains("unsupported_version"));
    assert_eq!(bad("schema = 1", "schema = 1\nunknown_key = true").code, "site_config_parse");
    assert_eq!(bad("agent_id = \"002\"\nname", "agent_id = \"2\"\nname").code, "site_config_invalid");
    assert_eq!(bad("cidr = \"192.0.2.0/25\"", "cidr = \"nonsense\"").code, "site_config_invalid");
    assert_eq!(bad("mac = \"02:00:5e:00:53:01\"", "mac = \"02:00:5E:00:53:01\"").code, "site_config_invalid");
    assert_eq!(bad("families = [\"sysstat_sa1\", \"dpkg_savelog\"]", "families = [\"sysstat_sa1\", \"bogus\"]").code, "site_config_invalid");
}

#[test]
fn routine_bindings_without_a_collector_are_refused() {
    let only_routine = "schema = 1\n[[routine.session]]\nagent_id = \"002\"\nhost = \"a.example.test\"\naccount = \"svc\"\nsource_ip = \"192.0.2.1\"\n";
    assert_eq!(SiteConfig::from_toml_str(only_routine).unwrap_err().code, "site_config_invalid");
    assert!(SiteConfig::from_toml_str("schema = 1\n").is_ok());
}
