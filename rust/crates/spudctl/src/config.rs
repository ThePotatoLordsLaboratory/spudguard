//! `/etc/spudguard/spudctl.toml`: host topology for releases. Root-owned, read
//! once with [`spud_store::fs::read_trusted_config`]; its sha256 goes into every
//! receipt. Unknown keys are refused.
//!
//! The roles list is the authority on which units import the release: every role
//! unit is drained and restarted on every switch (draining only
//! some of them would leave the others running modules that changed under them).

use crate::error::{Result, ensure, rej};
use crate::runner::UnitName;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Default config path.
pub const DEFAULT_CONFIG: &str = "/etc/spudguard/spudctl.toml";
/// Config size bound.
pub const MAX_CONFIG_BYTES: u64 = 256 * 1024;
/// Maximum roles.
pub const MAX_ROLES: usize = 64;

/// Paths.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Paths {
    /// Directory of content-addressed release trees.
    pub releases_dir: PathBuf,
    /// The release symlink every unit runs from.
    pub current_link: PathBuf,
    /// spudctl state (receipts, install plans). Owner-only.
    pub state_dir: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Paths {
            releases_dir: "/opt/spudguard/releases".into(),
            current_link: "/opt/spudguard/current".into(),
            state_dir: "/var/lib/spudguard/spudctl".into(),
        }
    }
}

/// Promotion bounds.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct PromoteCfg {
    /// Bounded graceful drain for `drain = true` roles (Python used 1200 s).
    pub drain_timeout_secs: u64,
    /// Bounded stop for other roles.
    pub stop_timeout_secs: u64,
    /// Bounded start.
    pub start_timeout_secs: u64,
    /// After a unit is active, it must stay active with the same PID this long.
    pub settle_secs: u64,
    /// Status poll interval.
    pub poll_interval_ms: u64,
    /// Smoke-test bound per role.
    pub smoke_timeout_secs: u64,
    /// Units that must keep their PID and state across a switch (receipt check).
    pub preserve: Vec<String>,
    /// Refuse when a unit not listed as a role references the release paths.
    pub refuse_undeclared_importers: bool,
}

impl Default for PromoteCfg {
    fn default() -> Self {
        PromoteCfg {
            drain_timeout_secs: 1200,
            stop_timeout_secs: 120,
            start_timeout_secs: 60,
            settle_secs: 5,
            poll_interval_ms: 500,
            smoke_timeout_secs: 60,
            preserve: Vec::new(),
            refuse_undeclared_importers: true,
        }
    }
}

/// Qualification sandbox (mirrors `qualify_backend.py`'s systemd-run properties).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct QualifyCfg {
    /// Unprivileged user the suites run as.
    pub user: String,
    /// Group (defaults to the user's).
    pub group: Option<String>,
    /// `MemoryMax=` in MiB.
    pub memory_max_mib: u64,
    /// `CPUQuota=` in percent.
    pub cpu_quota_percent: u64,
    /// `TasksMax=`.
    pub tasks_max: u64,
    /// Private `/tmp` tmpfs size in MiB.
    pub tmpfs_mib: u64,
    /// Cap on captured stdout and stderr per suite.
    pub max_output_bytes: usize,
    /// Absolute programs a suite may name (anything else must be an executable in the release).
    pub allowed_programs: Vec<PathBuf>,
    /// Test manifest, relative to the release root (so it is part of the release identity).
    pub manifest_path: String,
}

impl Default for QualifyCfg {
    fn default() -> Self {
        QualifyCfg {
            user: "spud-qualify".into(),
            group: None,
            memory_max_mib: 512,
            cpu_quota_percent: 50,
            tasks_max: 64,
            tmpfs_mib: 192,
            max_output_bytes: 16 * 1024 * 1024,
            allowed_programs: Vec::new(),
            manifest_path: "qualification/test-manifest.json".into(),
        }
    }
}

/// An access probe run before an install commits.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    /// Name (for receipts).
    pub name: String,
    /// Absolute argv.
    pub argv: Vec<String>,
    /// Bound.
    #[serde(default = "default_probe_timeout")]
    pub timeout_secs: u64,
}

fn default_probe_timeout() -> u64 {
    20
}

/// Node-executor install (Q&R §5.11 commit-or-rollback dead-man).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct InstallCfg {
    /// Dead-man delay: the timer rolls back unless committed first.
    pub deadman_secs: u64,
    /// Commit only if at least this much dead-man time remains.
    pub commit_margin_secs: u64,
    /// The spudctl the dead-man runs (must live outside the releases directory).
    pub rollback_program: PathBuf,
    /// Probes that must all pass before COMMIT.
    pub probe: Vec<Probe>,
}

impl Default for InstallCfg {
    fn default() -> Self {
        InstallCfg {
            deadman_secs: 120,
            commit_margin_secs: 20,
            rollback_program: "/usr/local/sbin/spudctl".into(),
            probe: Vec::new(),
        }
    }
}

/// A role: one unit that runs from the release.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Role {
    /// Role name.
    pub name: String,
    /// Its systemd unit.
    pub unit: String,
    /// The unit's service user (the smoke test runs as this UID).
    pub user: String,
    /// Graceful drain with the long bound (the investigator).
    #[serde(default)]
    pub drain: bool,
    /// Smoke argv; `argv[0]` is relative to the release root and must be executable there.
    #[serde(default)]
    pub smoke: Vec<String>,
    #[serde(default)]
    pub health: Option<Health>,
    #[serde(default)]
    pub rehearse: Vec<String>,
    #[serde(default = "rehearse_timeout")]
    pub rehearse_timeout_secs: u64,
}

fn rehearse_timeout() -> u64 { 60 }

/// Fresh health records required after a start.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub file: PathBuf,
    pub records: u32,
    pub max_wait_secs: u64,
    pub time_field: String,
    #[serde(default)]
    pub must_be_null: Vec<String>,
}

/// Trusted public SK Ed25519 signer; public_key is the base64 SSH wire blob.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSigner {
    pub key_id: String,
    pub class: String,
    pub public_key: String,
}

/// Release authority is explicit; legacy signer-only configuration remains pinned.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReleaseApproval {
    pub mode: ReleaseApprovalMode,
    pub minimum_grade: Option<String>,
}
#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
pub enum ReleaseApprovalMode {
    #[serde(rename = "pinned-keys")]
    PinnedKeys,
    #[serde(rename = "host-method")]
    HostMethod,
}

/// The whole config.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Paths.
    pub paths: Paths,
    pub trusted_release_signers: Vec<ReleaseSigner>,
    pub release_approval: Option<ReleaseApproval>,
    /// Promotion bounds.
    pub promote: PromoteCfg,
    /// Qualification sandbox.
    pub qualify: QualifyCfg,
    /// Node-executor install.
    pub install: InstallCfg,
    /// Roles, in stop/start order.
    #[serde(rename = "role")]
    pub roles: Vec<Role>,
}

/// A loaded config and its digest.
#[derive(Clone, Debug)]
pub struct Loaded {
    /// Parsed config.
    pub config: Config,
    /// sha256 of the bytes read (recorded in every receipt).
    pub sha256: String,
    /// Where it came from.
    pub path: PathBuf,
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn valid_user(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

impl Config {
    pub fn host_release_approval(&self) -> bool {
        self.release_approval.as_ref().is_some_and(|a| a.mode == ReleaseApprovalMode::HostMethod)
    }

    /// Parse and validate TOML text.
    pub fn from_toml(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text).map_err(|_| rej("config_invalid"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load from a trusted (root- or self-owned, not group/world-writable) file.
    pub fn load(path: &Path) -> Result<Loaded> {
        let (bytes, sha256) = spud_store::fs::read_trusted_config(path, MAX_CONFIG_BYTES)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| rej("config_invalid"))?;
        Ok(Loaded { config: Self::from_toml(text)?, sha256, path: path.to_path_buf() })
    }

    /// Semantic validation.
    pub fn validate(&self) -> Result<()> {
        crate::release_keys::ReleaseKeys::new(&self.trusted_release_signers)?;
        if let Some(grade) = self.release_approval.as_ref().and_then(|a| a.minimum_grade.as_deref()) { crate::release_approval::grade(grade)?; }
        let p = &self.paths;
        for path in [&p.releases_dir, &p.current_link, &p.state_dir] {
            ensure(
                path.is_absolute() && path.to_str().is_some_and(|s| !s.contains("/../") && !s.ends_with("/..")),
                "config_path",
            )?;
        }
        ensure(!p.current_link.starts_with(&p.releases_dir), "config_path")?;
        let pr = &self.promote;
        ensure((1..=3600).contains(&pr.drain_timeout_secs), "config_bounds")?;
        ensure((1..=900).contains(&pr.stop_timeout_secs), "config_bounds")?;
        ensure((1..=900).contains(&pr.start_timeout_secs), "config_bounds")?;
        ensure(pr.settle_secs <= 300, "config_bounds")?;
        ensure((10..=10_000).contains(&pr.poll_interval_ms), "config_bounds")?;
        ensure((1..=900).contains(&pr.smoke_timeout_secs), "config_bounds")?;
        ensure(pr.preserve.len() <= 256, "config_bounds")?;
        ensure(self.roles.len() <= MAX_ROLES, "config_bounds")?;
        let mut names = BTreeSet::new();
        let mut units = BTreeSet::new();
        for r in &self.roles {
            ensure(valid_name(&r.name) && names.insert(r.name.clone()), "config_role")?;
            let u = UnitName::parse(&r.unit)?;
            ensure(u.as_str().ends_with(".service") && units.insert(u), "config_role")?;
            ensure(valid_user(&r.user), "config_role")?;
            ensure(r.rehearse.len() <= 32 && (1..=900).contains(&r.rehearse_timeout_secs), "config_role")?;
            if let Some(first) = r.rehearse.first() {
                ensure(crate::inventory::is_valid_rel_path(first), "config_role")?;
            }
            ensure(r.rehearse.iter().chain(&r.smoke).all(|s| s.len() <= 4096 && !s.contains('\0')), "config_role")?;
            if let Some(h) = &r.health {
                ensure(h.file.is_absolute() && (1..=32).contains(&h.records) && (1..=3600).contains(&h.max_wait_secs), "config_health")?;
                ensure(valid_name(&h.time_field) && h.must_be_null.len() <= 32 && h.must_be_null.iter().all(|s| valid_name(s)), "config_health")?;
            }
            ensure(r.smoke.len() <= 32, "config_role")?;
            if let Some(first) = r.smoke.first() {
                ensure(crate::inventory::is_valid_rel_path(first), "config_role")?;
            }
        }
        for u in &pr.preserve {
            let u = UnitName::parse(u)?;
            ensure(!units.contains(&u), "preserve_overlaps_role")?;
        }
        let q = &self.qualify;
        ensure(valid_user(&q.user) && q.group.as_deref().is_none_or(valid_user), "config_qualify")?;
        ensure((16..=65_536).contains(&q.memory_max_mib), "config_qualify")?;
        ensure((1..=1600).contains(&q.cpu_quota_percent), "config_qualify")?;
        ensure((1..=4096).contains(&q.tasks_max), "config_qualify")?;
        ensure((1..=8192).contains(&q.tmpfs_mib), "config_qualify")?;
        ensure((1024..=crate::runner::HARD_MAX_OUTPUT).contains(&q.max_output_bytes), "config_qualify")?;
        ensure(q.allowed_programs.iter().all(|p| p.is_absolute()), "config_qualify")?;
        ensure(crate::inventory::is_valid_rel_path(&q.manifest_path), "config_qualify")?;
        let i = &self.install;
        ensure((30..=3600).contains(&i.deadman_secs), "config_install")?;
        ensure(i.commit_margin_secs >= 5 && i.commit_margin_secs < i.deadman_secs, "config_install")?;
        ensure(i.rollback_program.is_absolute(), "config_install")?;
        ensure(
            !i.rollback_program.starts_with(&p.releases_dir) && !i.rollback_program.starts_with(&p.current_link),
            "deadman_program_in_release",
        )?;
        ensure(i.probe.len() <= 32, "config_install")?;
        for pb in &i.probe {
            ensure(valid_name(&pb.name), "config_probe")?;
            ensure(pb.argv.first().is_some_and(|a| a.starts_with('/')) && pb.argv.len() <= 64, "config_probe")?;
            ensure((1..=600).contains(&pb.timeout_secs), "config_probe")?;
        }
        Ok(())
    }

    /// Role units in order.
    pub fn role_units(&self) -> Result<Vec<UnitName>> {
        self.roles.iter().map(|r| UnitName::parse(&r.unit)).collect()
    }

    /// Preserved units.
    pub fn preserve_units(&self) -> Result<Vec<UnitName>> {
        self.promote.preserve.iter().map(|u| UnitName::parse(u)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const SAMPLE: &str = r#"
[paths]
releases_dir = "/opt/spudguard/releases"
current_link = "/opt/spudguard/current"
state_dir = "/var/lib/spudguard/spudctl"

[promote]
preserve = ["wazuh-manager.service"]

[[role]]
name = "investigate"
unit = "sg-investigate.service"
user = "spud-ai"
drain = true
smoke = ["bin/sg-investigate", "--smoke"]

[[role]]
name = "ingest"
unit = "sg-ingest.service"
user = "spud-ingest"
"#;

    #[test]
    fn release_document_example_and_health_bounds() {
        let doc = include_str!("../RELEASES.md");
        let sample = doc.split("```toml\n").nth(1).unwrap().split("```").next().unwrap();
        assert!(Config::from_toml(sample).is_ok());
        for (old, new) in [("records = 2", "records = 0"), ("max_wait_secs = 180", "max_wait_secs = 3601"), ("rehearse_timeout_secs = 60", "rehearse_timeout_secs = 0")] {
            assert!(Config::from_toml(&sample.replace(old, new)).is_err());
        }
    }

    #[test]
    fn sample_config_parses() {
        let c = Config::from_toml(SAMPLE).unwrap();
        assert_eq!(c.roles.len(), 2);
        assert!(c.roles[0].drain);
        assert_eq!(c.promote.drain_timeout_secs, 1200);
    }

    #[test]
    fn unknown_keys_and_bad_values_are_refused() {
        assert_eq!(Config::from_toml("[paths]\nbogus = 1\n").unwrap_err().code(), "config_invalid");
        assert_eq!(Config::from_toml("[paths]\nstate_dir = \"relative\"\n").unwrap_err().code(), "config_path");
        let dup = format!("{SAMPLE}\n[[role]]\nname = \"investigate\"\nunit = \"x.service\"\nuser = \"u\"\n");
        assert_eq!(Config::from_toml(&dup).unwrap_err().code(), "config_role");
        let overlap = SAMPLE.replace("wazuh-manager.service", "sg-ingest.service");
        assert_eq!(Config::from_toml(&overlap).unwrap_err().code(), "preserve_overlaps_role");
        let deadman_in_release = "[install]\nrollback_program = \"/opt/spudguard/current/bin/spudctl\"\n";
        assert_eq!(Config::from_toml(deadman_in_release).unwrap_err().code(), "deadman_program_in_release");
        let no_bound = "[promote]\ndrain_timeout_secs = 0\n";
        assert_eq!(Config::from_toml(no_bound).unwrap_err().code(), "config_bounds");
    }
}
