//! Transactional binary swap, pre-apply manager rehearsal, service health verification,
//! automatic rollback, and atomic `update-status.json` recording.
use crate::error::{Result, ensure, rej};
use crate::update::fetch::{DEFAULT_GITHUB_REPO, DownloadedAssets, ReleaseSource, validate_repo_slug};
use crate::update::verify::{
    AllowedSigner, ExtractedBundle, SemVer, VerifiedManifest, VerifiedReleaseSignature, extract_verified_tarball,
    parse_sha256sums, verify_release_manifest, verify_sums_signature,
};
use serde::{Deserialize, Serialize};
use spud_proto::{Sha256Hex, Value, map_of};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Status snapshot schema consumed read-only by `spud-console` (`/updates`).
pub const UPDATE_STATUS_SCHEMA: &str = "spudguard.update-status.v1";

/// Release profile governing which binaries are installed and which services are restarted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateProfile {
    Manager,
    Sensor,
    Full,
}

impl UpdateProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            UpdateProfile::Manager => "manager",
            UpdateProfile::Sensor => "sensor",
            UpdateProfile::Full => "full",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "manager" => Ok(UpdateProfile::Manager),
            "sensor" => Ok(UpdateProfile::Sensor),
            "full" => Ok(UpdateProfile::Full),
            _ => Err(rej("update_profile_invalid")),
        }
    }

    /// Binaries installed for this profile (aligned with `wave19` `package_release.py`).
    pub fn binaries(self) -> &'static [&'static str] {
        match self {
            UpdateProfile::Manager => {
                &["spudd", "spud-console", "spudctl", "spud-feedsd", "spud-dns-fetch", "spud-network-summary"]
            }
            UpdateProfile::Sensor => &["spud-agent", "spudctl", "spud-flowd", "spud-netsensord", "spud-rootwatch"],
            UpdateProfile::Full => &[
                "spudd",
                "spud-console",
                "spudctl",
                "spud-feedsd",
                "spud-dns-fetch",
                "spud-network-summary",
                "spud-agent",
                "spud-flowd",
                "spud-netsensord",
                "spud-rootwatch",
                "sg-verify",
                "sg-apply",
                "sg-guardian",
                "sg-notify",
            ],
        }
    }

    /// Systemd services to restart if active after swapping binaries.
    pub fn services(self, include_gateway: bool) -> Vec<&'static str> {
        let mut out = Vec::new();
        if matches!(self, UpdateProfile::Manager | UpdateProfile::Full) {
            out.extend(["spudguard-shadow.service", "spudguard-shadow-console.service", "spud-feedsd.service"]);
            if include_gateway {
                out.push("spudguard-gateway.service");
            }
        }
        if matches!(self, UpdateProfile::Sensor | UpdateProfile::Full) {
            out.extend(["spud-agent.service", "spud-flowd.service", "spud-netsensord.service"]);
        }
        out
    }
}

/// Release channel policy (`stable` by default; `prerelease` is opt-in).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    Stable,
    Prerelease,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            UpdateChannel::Stable => "stable",
            UpdateChannel::Prerelease => "prerelease",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "stable" => Ok(UpdateChannel::Stable),
            "prerelease" => Ok(UpdateChannel::Prerelease),
            _ => Err(rej("update_channel_invalid")),
        }
    }
}

/// UTC daily maintenance window (`HH:MM-HH:MM`) constraining unattended auto-updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaintenanceWindow {
    pub start_minute: u16,
    pub end_minute: u16,
}

impl MaintenanceWindow {
    pub fn parse(raw: &str) -> Result<Self> {
        let (a, b) = raw.split_once('-').ok_or_else(|| rej("update_window_invalid"))?;
        let start_minute = parse_hhmm(a)?;
        let end_minute = parse_hhmm(b)?;
        ensure(start_minute != end_minute, "update_window_invalid")?;
        Ok(Self { start_minute, end_minute })
    }

    /// True when the UTC timestamp `now_unix` falls inside this window.
    pub fn contains_unix(self, now_unix: i64) -> bool {
        let secs_in_day = now_unix.rem_euclid(86_400);
        let minute = u16::try_from(secs_in_day / 60).unwrap_or(0);
        if self.start_minute < self.end_minute {
            minute >= self.start_minute && minute < self.end_minute
        } else {
            minute >= self.start_minute || minute < self.end_minute
        }
    }
}

fn parse_hhmm(raw: &str) -> Result<u16> {
    let (hh, mm) = raw.split_once(':').ok_or_else(|| rej("update_window_invalid"))?;
    ensure(hh.len() == 2 && mm.len() == 2, "update_window_invalid")?;
    let h: u16 = hh.parse().map_err(|_| rej("update_window_invalid"))?;
    let m: u16 = mm.parse().map_err(|_| rej("update_window_invalid"))?;
    ensure(h < 24 && m < 60, "update_window_invalid")?;
    Ok(h * 60 + m)
}

/// On-disk `[updates]` configuration file (`/etc/spudguard/update.toml`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateConfigFile {
    pub updates: UpdateConfig,
}

/// Update & opt-in auto-update policy. Safe defaults: `auto_update = false`,
/// `channel = "stable"`, `allow_major = false`, `rehearse_before_apply = true`,
/// `preserve_gateway = true`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateConfig {
    #[serde(default)]
    pub auto_update: bool,
    #[serde(default = "default_channel")]
    pub channel: UpdateChannel,
    #[serde(default)]
    pub allow_major: bool,
    #[serde(default = "default_profile")]
    pub profile: UpdateProfile,
    #[serde(default = "default_repo")]
    pub repo: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub allow_private_mirror: bool,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub allowed_signers: Option<PathBuf>,
    #[serde(default = "default_bin_dir")]
    pub bin_dir: PathBuf,
    #[serde(default = "default_libexec_dir")]
    pub libexec_dir: PathBuf,
    #[serde(default = "default_staging_dir")]
    pub staging_dir: PathBuf,
    #[serde(default = "default_status_file")]
    pub status_file: PathBuf,
    #[serde(default)]
    pub site_config: Option<PathBuf>,
    #[serde(default)]
    pub manager_state: Option<PathBuf>,
    #[serde(default)]
    pub maintenance_window_utc: Option<String>,
    #[serde(default = "default_health_timeout")]
    pub health_timeout_seconds: u64,
    #[serde(default = "default_true")]
    pub rehearse_before_apply: bool,
    #[serde(default = "default_true")]
    pub preserve_gateway: bool,
}

fn default_channel() -> UpdateChannel {
    UpdateChannel::Stable
}
fn default_profile() -> UpdateProfile {
    UpdateProfile::Manager
}
fn default_repo() -> String {
    DEFAULT_GITHUB_REPO.to_owned()
}
fn default_bin_dir() -> PathBuf {
    PathBuf::from("/usr/local/bin")
}
fn default_libexec_dir() -> PathBuf {
    PathBuf::from("/usr/local/libexec/spudguard")
}
fn default_staging_dir() -> PathBuf {
    PathBuf::from("/var/lib/spudguard/updates")
}
fn default_status_file() -> PathBuf {
    PathBuf::from("/var/lib/spudguard/update-status.json")
}
fn default_health_timeout() -> u64 {
    60
}
fn default_true() -> bool {
    true
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            auto_update: false,
            channel: default_channel(),
            allow_major: false,
            profile: default_profile(),
            repo: default_repo(),
            base_url: None,
            allow_private_mirror: false,
            ca_file: None,
            allowed_signers: None,
            bin_dir: default_bin_dir(),
            libexec_dir: default_libexec_dir(),
            staging_dir: default_staging_dir(),
            status_file: default_status_file(),
            site_config: None,
            manager_state: None,
            maintenance_window_utc: None,
            health_timeout_seconds: default_health_timeout(),
            rehearse_before_apply: true,
            preserve_gateway: true,
        }
    }
}

impl UpdateConfig {
    /// Load and validate `/etc/spudguard/update.toml` (owner/root readable, bounded <= 64 KiB).
    pub fn load(path: &Path) -> Result<Self> {
        ensure(path.is_absolute(), "absolute_path_required")?;
        let bytes = crate::update::fetch::read_regular_bounded(path, 64 * 1024)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| rej("update_config_invalid"))?;
        let wrapped: UpdateConfigFile = toml::from_str(text).map_err(|_| rej("update_config_invalid"))?;
        wrapped.updates.validate()?;
        Ok(wrapped.updates)
    }

    pub fn validate(&self) -> Result<()> {
        validate_repo_slug(&self.repo)?;
        ensure((10..=300).contains(&self.health_timeout_seconds), "update_config_invalid")?;
        for path in [&self.bin_dir, &self.libexec_dir, &self.staging_dir, &self.status_file] {
            ensure(path.is_absolute(), "absolute_path_required")?;
        }
        for p in [&self.ca_file, &self.allowed_signers, &self.site_config, &self.manager_state].into_iter().flatten() {
            ensure(p.is_absolute(), "absolute_path_required")?;
        }
        if let Some(w) = &self.maintenance_window_utc {
            let _ = MaintenanceWindow::parse(w)?;
        }
        Ok(())
    }

    /// Resolve the destination directory for a given binary name, aligned with shipped systemd units:
    /// `spud-agent` and `spud-rootwatch` run from `bin_dir` (`/usr/local/bin`), while manager,
    /// flow, netsensor, feeds, `spudctl`, and `sg-*` helpers run from `libexec_dir`.
    pub fn dest_path_for(&self, binary: &str) -> PathBuf {
        if matches!(binary, "spud-agent" | "spud-rootwatch") {
            self.bin_dir.join(binary)
        } else {
            self.libexec_dir.join(binary)
        }
    }
}

/// Host service & rehearsal operations abstracted for deterministic offline testing.
pub trait ServiceOps {
    /// Run `<staged_spudd> rehearse-upgrade` against `manager_state` and `site_config`.
    fn rehearse_manager(&mut self, staged_spudd: &Path, state: &Path, site: &Path, scratch: &Path) -> Result<()>;
    /// True when systemd reports `service` is currently active.
    fn is_active(&mut self, service: &str) -> Result<bool>;
    /// Restart `service`.
    fn restart(&mut self, service: &str) -> Result<()>;
    /// Verify `service` is active and healthy within `timeout`.
    fn wait_healthy(&mut self, service: &str, timeout: Duration) -> Result<()>;
}

fn systemctl_path() -> &'static str {
    if Path::new("/usr/bin/systemctl").exists() { "/usr/bin/systemctl" } else { "/bin/systemctl" }
}

/// Production systemd + `spudd rehearse-upgrade` controller.
pub struct SystemdOps;

impl ServiceOps for SystemdOps {
    fn rehearse_manager(&mut self, staged_spudd: &Path, state: &Path, site: &Path, scratch: &Path) -> Result<()> {
        let state_meta = fs::symlink_metadata(state).map_err(|_| rej("update_rehearse_path"))?;
        ensure(state_meta.is_dir() && !state_meta.file_type().is_symlink(), "update_rehearse_path")?;

        // When auto-update runs as root against a non-root 0700 manager state directory, drop
        // privileges to the state directory's owner so spudd's private-dir custody checks pass.
        let (out, cleanup_dir) = if nix::unistd::geteuid().is_root() && state_meta.uid() != 0 {
            let mut nonce = [0u8; 12];
            getrandom::getrandom(&mut nonce).map_err(|_| rej("update_random_failed"))?;
            let run_root = std::env::temp_dir().join(format!("spudctl-rehearse-{}", hex::encode(nonce)));
            let sub_scratch = run_root.join("scratch");
            let spudd_copy = run_root.join("spudd");
            let uid = state_meta.uid();
            let gid = state_meta.gid();
            let prep = (|| -> Result<()> {
                fs::DirBuilder::new().mode(0o700).create(&run_root)?;
                std::os::unix::fs::chown(&run_root, Some(uid), Some(gid))?;
                fs::DirBuilder::new().mode(0o700).create(&sub_scratch)?;
                std::os::unix::fs::chown(&sub_scratch, Some(uid), Some(gid))?;
                copy_atomic_mode(staged_spudd, &spudd_copy, 0o700)?;
                std::os::unix::fs::chown(&spudd_copy, Some(uid), Some(gid))?;
                Ok(())
            })();
            if let Err(e) = prep {
                let _ = fs::remove_dir_all(&run_root);
                return Err(e);
            }
            let mut cmd = Command::new(&spudd_copy);
            cmd.uid(uid).gid(gid).args([
                "rehearse-upgrade",
                "--state",
                state.to_str().ok_or_else(|| rej("update_rehearse_path"))?,
                "--site",
                site.to_str().ok_or_else(|| rej("update_rehearse_path"))?,
                "--scratch",
                sub_scratch.to_str().ok_or_else(|| rej("update_rehearse_path"))?,
            ]);
            (cmd.output().map_err(|_| rej("update_rehearse_exec_failed")), Some(run_root))
        } else {
            let res = Command::new(staged_spudd)
                .args([
                    "rehearse-upgrade",
                    "--state",
                    state.to_str().ok_or_else(|| rej("update_rehearse_path"))?,
                    "--site",
                    site.to_str().ok_or_else(|| rej("update_rehearse_path"))?,
                    "--scratch",
                    scratch.to_str().ok_or_else(|| rej("update_rehearse_path"))?,
                ])
                .output()
                .map_err(|_| rej("update_rehearse_exec_failed"));
            (res, None)
        };
        if let Some(dir) = cleanup_dir {
            let _ = fs::remove_dir_all(&dir);
        }
        let out = out?;
        ensure(out.status.success(), "update_rehearse_failed")?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let last = stdout.lines().rev().find(|l| !l.trim().is_empty()).ok_or_else(|| rej("update_rehearse_failed"))?;
        let parsed: serde_json::Value = serde_json::from_str(last).map_err(|_| rej("update_rehearse_failed"))?;
        ensure(parsed.get("status").and_then(serde_json::Value::as_str) == Some("ok"), "update_rehearse_failed")
    }

    fn is_active(&mut self, service: &str) -> Result<bool> {
        let status = Command::new(systemctl_path())
            .args(["is-active", "--quiet", service])
            .status()
            .map_err(|_| rej("update_systemctl_failed"))?;
        Ok(status.success())
    }

    fn restart(&mut self, service: &str) -> Result<()> {
        let status = Command::new(systemctl_path())
            .args(["restart", service])
            .status()
            .map_err(|_| rej("update_service_restart_failed"))?;
        ensure(status.success(), "update_service_restart_failed")
    }

    fn wait_healthy(&mut self, service: &str, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let settle = Duration::from_secs(2);
        while Instant::now() < deadline {
            if self.is_active(service)? {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if !remaining.is_zero() {
                    std::thread::sleep(settle.min(remaining));
                }
                if self.is_active(service)? {
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        Err(rej("update_service_unhealthy"))
    }
}

/// Complete verification result for a downloaded release bundle.
pub struct VerifiedRelease {
    pub signature: VerifiedReleaseSignature,
    pub manifest: VerifiedManifest,
    pub extracted: ExtractedBundle,
}

/// Verify `SHA256SUMS.sig`, `SHA256SUMS`, `RELEASE_MANIFEST-<target>.json`, tarball digest,
/// and extract + verify every binary into `extract_dir`.
pub fn verify_and_extract(
    assets: &DownloadedAssets,
    signers: &[AllowedSigner],
    extract_dir: &Path,
) -> Result<VerifiedRelease> {
    let signature = verify_sums_signature(&assets.sums_bytes, &assets.sig_bytes, signers)?;
    let sums = parse_sha256sums(&assets.sums_bytes)?;

    let expected_manifest_sha = sums.get(&assets.manifest_name).ok_or_else(|| rej("update_sums_missing_manifest"))?;
    let actual_manifest_sha = spud_proto::digest::sha256_hex(&assets.manifest_bytes);
    ensure(&actual_manifest_sha == expected_manifest_sha, "update_manifest_digest_mismatch")?;

    let expected_tarball_sha = sums.get(&assets.tarball_name).ok_or_else(|| rej("update_sums_missing_tarball"))?;
    let manifest = verify_release_manifest(
        &assets.manifest_bytes,
        &assets.version.tag(),
        &assets.target,
        &assets.tarball_name,
        expected_tarball_sha,
    )?;
    let extracted = extract_verified_tarball(&assets.tarball_bytes, &manifest, extract_dir)?;
    Ok(VerifiedRelease { signature, manifest, extracted })
}

/// Persisted read-only status snapshot (`spudguard.update-status.v1`) written atomically (`0600`)
/// for `spudctl update status` and `spud-console` (`/updates`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateStatus {
    pub schema: String,
    pub authority: String,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub channel: String,
    pub profile: String,
    pub auto_update_enabled: bool,
    pub maintenance_window_utc: Option<String>,
    pub target: String,
    pub signing_key_fingerprint: String,
    pub checked_at: i64,
    pub last_applied_version: Option<String>,
    pub last_applied_at: Option<i64>,
    pub last_result: String,
    pub rolled_back: bool,
    pub error_code: Option<String>,
}

/// Read an existing `spudguard.update-status.v1` snapshot best-effort so periodic checks can
/// preserve `last_applied_version` / `last_applied_at` history without failing when absent.
pub fn read_existing_status(path: &Path) -> Option<UpdateStatus> {
    if !path.is_absolute() {
        return None;
    }
    let bytes = crate::update::fetch::read_regular_bounded(path, 64 * 1024).ok()?;
    let parsed: UpdateStatus = serde_json::from_slice(&bytes).ok()?;
    (parsed.schema == UPDATE_STATUS_SCHEMA).then_some(parsed)
}

/// Write `status` atomically (`0600`), preserving a non-root `0700` parent directory's owner
/// (e.g. `spudguard-shadow`) when invoked as `root` by `spudguard-auto-update.service`.
pub fn write_status_snapshot(path: &Path, status: &UpdateStatus) -> Result<()> {
    let parent = path.parent().ok_or_else(|| rej("update_dest_invalid"))?;
    ensure_dir_mode(parent, 0o700)?;
    let pmeta = fs::symlink_metadata(parent)?;
    ensure(pmeta.is_dir() && !pmeta.file_type().is_symlink(), "update_dir_invalid")?;
    ensure((pmeta.mode() & 0o077) == 0, "update_status_dir_permissions")?;

    let val = spud_proto::to_value(status)?;
    let bytes = spud_proto::canonical::to_vec(&val);
    let me = nix::unistd::geteuid();
    if pmeta.uid() == me.as_raw() {
        spud_store::fs::write_private_file_atomic(path, &bytes)?;
        return Ok(());
    }
    ensure(me.is_root(), "update_status_parent_owner")?;
    if let Ok(existing) = fs::symlink_metadata(path) {
        ensure(!existing.file_type().is_symlink() && existing.is_file(), "update_dest_not_regular")?;
    }
    let fname = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| rej("update_dest_invalid"))?;
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).map_err(|_| rej("update_random_failed"))?;
    let tmp = parent.join(format!(".{fname}.tmp-{}", hex::encode(nonce)));
    let res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(&tmp)?;
        file.write_all(&bytes)?;
        nix::unistd::fchown(
            &file,
            Some(nix::unistd::Uid::from_raw(pmeta.uid())),
            Some(nix::unistd::Gid::from_raw(pmeta.gid())),
        )
        .map_err(|_| rej("update_status_chown_failed"))?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        spud_store::fs::sync_dir(parent)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Policy and execution options for `apply_update`.
pub struct ApplyOptions<'a> {
    pub current_version: &'a SemVer,
    pub target_version: Option<&'a SemVer>,
    pub target_triple: &'a str,
    pub signers: &'a [AllowedSigner],
    pub auto_mode: bool,
    pub allow_downgrade: bool,
    pub include_gateway: bool,
    pub apply: bool,
    pub now_unix: i64,
}

/// Execute `spudctl update apply`: dry-run plan by default; with `apply = true`, verifies
/// signatures + hashes + optional manager rehearsal, swaps binaries atomically with backups,
/// restarts active services, verifies health, and rolls back automatically on any failure.
pub fn apply_update<S: ReleaseSource, O: ServiceOps>(
    cfg: &UpdateConfig,
    source: &S,
    ops: &mut O,
    opts: &ApplyOptions<'_>,
) -> Result<Value> {
    cfg.validate()?;
    let include_prerelease = cfg.channel == UpdateChannel::Prerelease;
    if opts.auto_mode {
        ensure(cfg.auto_update, "update_auto_disabled")?;
        ensure(!opts.allow_downgrade, "update_auto_downgrade_refused")?;
        if let Some(window_str) = &cfg.maintenance_window_utc {
            let window = MaintenanceWindow::parse(window_str)?;
            ensure(window.contains_unix(opts.now_unix), "update_outside_maintenance_window")?;
        }
    }

    let chosen = match opts.target_version {
        Some(v) => v.clone(),
        None => source.latest_release(include_prerelease)?.version,
    };
    if chosen.is_prerelease() {
        ensure(include_prerelease, "update_prerelease_not_allowed")?;
    }
    if chosen < *opts.current_version {
        ensure(opts.allow_downgrade && !opts.auto_mode, "update_downgrade_refused")?;
    }
    if chosen.is_major_bump_from(opts.current_version) && opts.auto_mode {
        ensure(cfg.allow_major, "update_major_bump_requires_approval")?;
    }
    let signer_fp = opts
        .signers
        .first()
        .map_or_else(|| crate::update::verify::PINNED_RELEASE_KEY_FINGERPRINT.to_owned(), |s| s.fingerprint.clone());

    if chosen == *opts.current_version && !opts.allow_downgrade {
        let _status_lock = if opts.apply { Some(acquire_status_lock(&cfg.status_file)?) } else { None };
        let prev = read_existing_status(&cfg.status_file);
        let unresolved_rb = prev.as_ref().is_some_and(has_unresolved_rollback);
        let status = UpdateStatus {
            schema: UPDATE_STATUS_SCHEMA.to_owned(),
            authority: "none".to_owned(),
            current_version: opts.current_version.tag(),
            latest_version: Some(chosen.tag()),
            update_available: false,
            channel: cfg.channel.as_str().to_owned(),
            profile: cfg.profile.as_str().to_owned(),
            auto_update_enabled: cfg.auto_update,
            maintenance_window_utc: cfg.maintenance_window_utc.clone(),
            target: opts.target_triple.to_owned(),
            signing_key_fingerprint: signer_fp,
            checked_at: opts.now_unix,
            last_applied_version: prev.as_ref().and_then(|p| p.last_applied_version.clone()),
            last_applied_at: prev.as_ref().and_then(|p| p.last_applied_at),
            last_result: if unresolved_rb {
                prev.as_ref().map_or_else(|| "rolled_back".to_owned(), |p| p.last_result.clone())
            } else {
                "up_to_date".to_owned()
            },
            rolled_back: unresolved_rb,
            error_code: if unresolved_rb { prev.as_ref().and_then(|p| p.error_code.clone()) } else { None },
        };
        let status_write_err =
            if opts.apply { write_status_snapshot(&cfg.status_file, &status).err().map(|e| e.code()) } else { None };
        let status_written = opts.apply && status_write_err.is_none();
        let mut out_map = map_of([
            ("status", Value::from("up_to_date")),
            ("current_version", Value::from(opts.current_version.tag())),
            ("target_version", Value::from(chosen.tag())),
            ("status_written", Value::from(status_written)),
            ("execution", Value::from("none")),
        ]);
        if let Some(code) = status_write_err {
            out_map.insert("status_write_error".into(), Value::from(code));
        }
        return Ok(Value::Object(out_map));
    }

    let want_binaries = cfg.profile.binaries();
    let restart_gateway = opts.include_gateway || !cfg.preserve_gateway;
    let candidate_services = cfg.profile.services(restart_gateway);

    if !opts.apply {
        return Ok(Value::Object(map_of([
            ("status", Value::from("planned")),
            ("execution", Value::from("none")),
            ("current_version", Value::from(opts.current_version.tag())),
            ("target_version", Value::from(chosen.tag())),
            ("target", Value::from(opts.target_triple)),
            ("profile", Value::from(cfg.profile.as_str())),
            ("auto_mode", Value::from(opts.auto_mode)),
            ("rehearse_before_apply", Value::from(cfg.rehearse_before_apply)),
            ("binaries", Value::from(want_binaries.iter().map(|s| Value::from(*s)).collect::<Vec<_>>())),
            ("services", Value::from(candidate_services.iter().map(|s| Value::from(*s)).collect::<Vec<_>>())),
            ("signing_key_fingerprint", Value::from(signer_fp)),
        ])));
    }

    // Serialize concurrent apply runs across manual, scheduled, and overlapping-destination invocations
    // by locking staging, install destinations, and status parent directories in deterministic order.
    ensure_dir_mode(&cfg.staging_dir, 0o700)?;
    let _update_locks = acquire_install_locks(cfg)?;

    let prev_status = read_existing_status(&cfg.status_file);
    let prev_applied_ver = prev_status.as_ref().and_then(|p| p.last_applied_version.clone());
    let prev_applied_at = prev_status.as_ref().and_then(|p| p.last_applied_at);
    let prev_unresolved_rb = prev_status.as_ref().is_some_and(has_unresolved_rollback);
    let prev_incomplete_recovery = prev_status.as_ref().is_some_and(has_prior_incomplete_recovery);

    // Download, cryptographically verify, and extract into a unique private staging folder.
    let assets = source.download_assets(&chosen, opts.target_triple)?;
    let mut tx_nonce = [0u8; 6];
    getrandom::getrandom(&mut tx_nonce).map_err(|_| rej("update_random_failed"))?;
    let tx_id = hex::encode(tx_nonce);
    let run_dir = cfg.staging_dir.join(format!("stage-{}-{}-{tx_id}", chosen.tag(), opts.now_unix));
    fs::DirBuilder::new().mode(0o700).create(&run_dir)?;
    let extract_dir = run_dir.join("bundle");
    fs::DirBuilder::new().mode(0o700).create(&extract_dir)?;

    let verified = match verify_and_extract(&assets, opts.signers, &extract_dir) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&run_dir);
            return Err(e);
        }
    };

    // Enforce profile compatibility and mandatory core binary coverage before any host mutation.
    if !profile_compatible(cfg.profile, &verified.manifest.profile) {
        let _ = fs::remove_dir_all(&run_dir);
        return Err(rej("update_profile_mismatch"));
    }
    for &req_bin in mandatory_binaries(cfg.profile) {
        if !verified.extracted.binaries.contains_key(req_bin) {
            let _ = fs::remove_dir_all(&run_dir);
            return Err(rej("update_incomplete_bundle"));
        }
    }

    // Determine which binaries from the signed bundle will be installed for this profile.
    let mut plan: Vec<(&str, PathBuf, PathBuf)> = Vec::new();
    for &bin in want_binaries {
        if let Some(staged_src) = verified.extracted.binaries.get(bin) {
            plan.push((bin, staged_src.clone(), cfg.dest_path_for(bin)));
        }
    }
    if plan.is_empty() {
        let _ = fs::remove_dir_all(&run_dir);
        return Err(rej("update_no_matching_binaries"));
    }

    // Pre-swap manager rehearsal gate: when enabled on Manager/Full profiles, require state & site.
    if cfg.rehearse_before_apply && matches!(cfg.profile, UpdateProfile::Manager | UpdateProfile::Full) {
        let (Some(state), Some(site), Some(staged_spudd)) =
            (&cfg.manager_state, &cfg.site_config, verified.extracted.binaries.get("spudd"))
        else {
            let _ = fs::remove_dir_all(&run_dir);
            return Err(rej("update_rehearse_config_required"));
        };
        let scratch = run_dir.join("rehearse-scratch");
        fs::DirBuilder::new().mode(0o700).create(&scratch)?;
        let res = ops.rehearse_manager(staged_spudd, state, site, &scratch);
        let _ = fs::remove_dir_all(&scratch);
        if let Err(e) = res {
            let _ = fs::remove_dir_all(&run_dir);
            let status = UpdateStatus {
                schema: UPDATE_STATUS_SCHEMA.to_owned(),
                authority: "none".to_owned(),
                current_version: opts.current_version.tag(),
                latest_version: Some(chosen.tag()),
                update_available: true,
                channel: cfg.channel.as_str().to_owned(),
                profile: cfg.profile.as_str().to_owned(),
                auto_update_enabled: cfg.auto_update,
                maintenance_window_utc: cfg.maintenance_window_utc.clone(),
                target: opts.target_triple.to_owned(),
                signing_key_fingerprint: verified.signature.fingerprint.clone(),
                checked_at: opts.now_unix,
                last_applied_version: prev_applied_ver,
                last_applied_at: prev_applied_at,
                last_result: if prev_unresolved_rb {
                    prev_status.as_ref().map_or_else(|| "rollback_incomplete".to_owned(), |p| p.last_result.clone())
                } else {
                    "rehearsal_failed".to_owned()
                },
                rolled_back: prev_unresolved_rb,
                error_code: if prev_unresolved_rb {
                    prev_status.as_ref().and_then(|p| p.error_code.clone()).or_else(|| Some(e.code().to_owned()))
                } else {
                    Some(e.code().to_owned())
                },
            };
            write_status_snapshot(&cfg.status_file, &status)?;
            return Err(e);
        }
    }

    // Record which services are active before the swap so we restart only active services.
    let mut active_services: Vec<&'static str> = Vec::new();
    for svc in &candidate_services {
        if ops.is_active(svc)? {
            active_services.push(*svc);
        }
    }

    // Swap binaries atomically, retaining verified transaction-unique backups for rollback.
    // Record every replaced destination immediately upon rename (before parent sync_dir).
    let mut swapped: Vec<SwappedBinary> = Vec::new();
    let swap_res = (|| -> Result<()> {
        for (bin, src, dest) in &plan {
            let parent = dest.parent().ok_or_else(|| rej("update_dest_invalid"))?;
            ensure_dir_mode(parent, 0o755)?;
            let backup_path = backup_path_for(dest, &chosen.tag(), &tx_id);
            let backup = match fs::symlink_metadata(dest) {
                Ok(m) => {
                    ensure(m.is_file() && !m.file_type().is_symlink(), "update_dest_not_regular")?;
                    let orig_bytes = fs::read(dest).map_err(|_| rej("update_orig_read_failed"))?;
                    let orig_sha = spud_proto::digest::sha256_hex(&orig_bytes);
                    copy_atomic_mode(dest, &backup_path, 0o755)?;
                    let bak_bytes = fs::read(&backup_path).map_err(|_| rej("update_backup_verify_failed"))?;
                    ensure(spud_proto::digest::sha256_hex(&bak_bytes) == orig_sha, "update_backup_verify_failed")?;
                    Some((backup_path, orig_sha))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            };
            copy_atomic_rename_only(src, dest, 0o755)?;
            swapped.push(SwappedBinary { name: (*bin).to_owned(), dest: dest.clone(), backup });
            spud_store::fs::sync_dir(parent)?;
        }
        Ok(())
    })();

    let timeout = Duration::from_secs(cfg.health_timeout_seconds);

    if let Err(e) = swap_res {
        let binaries_restored = rollback_binaries(&swapped);
        let mut rollback_services_healthy = true;
        for svc in &active_services {
            if !matches!(ops.is_active(svc), Ok(true))
                && (ops.restart(svc).is_err() || ops.wait_healthy(svc, timeout).is_err())
            {
                rollback_services_healthy = false;
            }
        }
        let recovery_complete = binaries_restored && rollback_services_healthy && !prev_incomplete_recovery;
        let _ = fs::remove_dir_all(&run_dir);
        let status_word = if recovery_complete { "rolled_back" } else { "rollback_incomplete" };
        let status = UpdateStatus {
            schema: UPDATE_STATUS_SCHEMA.to_owned(),
            authority: "none".to_owned(),
            current_version: opts.current_version.tag(),
            latest_version: Some(chosen.tag()),
            update_available: true,
            channel: cfg.channel.as_str().to_owned(),
            profile: cfg.profile.as_str().to_owned(),
            auto_update_enabled: cfg.auto_update,
            maintenance_window_utc: cfg.maintenance_window_utc.clone(),
            target: opts.target_triple.to_owned(),
            signing_key_fingerprint: verified.signature.fingerprint.clone(),
            checked_at: opts.now_unix,
            last_applied_version: prev_applied_ver,
            last_applied_at: prev_applied_at,
            last_result: status_word.to_owned(),
            rolled_back: true,
            error_code: Some(e.code().to_owned()),
        };
        let status_write_err = write_status_snapshot(&cfg.status_file, &status).err().map(|err| err.code());
        let mut out_map = map_of([
            ("status", Value::from(status_word)),
            ("reason", Value::from(e.code())),
            ("rollback_binaries_restored", Value::from(binaries_restored)),
            ("rollback_services_healthy", Value::from(rollback_services_healthy)),
            ("current_version", Value::from(opts.current_version.tag())),
            ("attempted_version", Value::from(chosen.tag())),
            ("execution", Value::from(status_word)),
        ]);
        if let Some(code) = status_write_err {
            out_map.insert("status_write_error".into(), Value::from(code));
        }
        return Ok(Value::Object(out_map));
    }

    // Restart active services and verify post-restart health; roll back automatically on failure.
    // Record each service BEFORE calling `ops.restart(svc)` so a restart that stops the process
    // and fails to start the replacement is still recovered and verified during rollback.
    let mut restarted: Vec<&'static str> = Vec::new();
    let health_res = (|| -> Result<()> {
        for svc in &active_services {
            restarted.push(*svc);
            ops.restart(svc)?;
            ops.wait_healthy(svc, timeout)?;
        }
        Ok(())
    })();

    if let Err(e) = health_res {
        let binaries_restored = rollback_binaries(&swapped);
        let mut rollback_restarts_ok = true;
        for svc in &active_services {
            let needs_restart = restarted.contains(svc) || !matches!(ops.is_active(svc), Ok(true));
            if needs_restart && (ops.restart(svc).is_err() || ops.wait_healthy(svc, timeout).is_err()) {
                rollback_restarts_ok = false;
            }
        }
        let recovery_complete = binaries_restored && rollback_restarts_ok && !prev_incomplete_recovery;
        let _ = fs::remove_dir_all(&run_dir);
        let status = UpdateStatus {
            schema: UPDATE_STATUS_SCHEMA.to_owned(),
            authority: "none".to_owned(),
            current_version: opts.current_version.tag(),
            latest_version: Some(chosen.tag()),
            update_available: true,
            channel: cfg.channel.as_str().to_owned(),
            profile: cfg.profile.as_str().to_owned(),
            auto_update_enabled: cfg.auto_update,
            maintenance_window_utc: cfg.maintenance_window_utc.clone(),
            target: opts.target_triple.to_owned(),
            signing_key_fingerprint: verified.signature.fingerprint.clone(),
            checked_at: opts.now_unix,
            last_applied_version: prev_applied_ver,
            last_applied_at: prev_applied_at,
            last_result: if recovery_complete { "rolled_back" } else { "rollback_incomplete" }.to_owned(),
            rolled_back: true,
            error_code: Some(e.code().to_owned()),
        };
        let status_write_err = write_status_snapshot(&cfg.status_file, &status).err().map(|err| err.code());
        let mut out_map = map_of([
            ("status", Value::from(if recovery_complete { "rolled_back" } else { "rollback_incomplete" })),
            ("reason", Value::from(e.code())),
            ("rollback_binaries_restored", Value::from(binaries_restored)),
            ("rollback_services_healthy", Value::from(rollback_restarts_ok)),
            ("current_version", Value::from(opts.current_version.tag())),
            ("attempted_version", Value::from(chosen.tag())),
            ("execution", Value::from(if recovery_complete { "rolled_back" } else { "rollback_incomplete" })),
        ]);
        if let Some(code) = status_write_err {
            out_map.insert("status_write_error".into(), Value::from(code));
        }
        return Ok(Value::Object(out_map));
    }

    let _ = fs::remove_dir_all(&run_dir);
    let status = UpdateStatus {
        schema: UPDATE_STATUS_SCHEMA.to_owned(),
        authority: "none".to_owned(),
        current_version: chosen.tag(),
        latest_version: Some(chosen.tag()),
        update_available: false,
        channel: cfg.channel.as_str().to_owned(),
        profile: cfg.profile.as_str().to_owned(),
        auto_update_enabled: cfg.auto_update,
        maintenance_window_utc: cfg.maintenance_window_utc.clone(),
        target: opts.target_triple.to_owned(),
        signing_key_fingerprint: verified.signature.fingerprint.clone(),
        checked_at: opts.now_unix,
        last_applied_version: Some(chosen.tag()),
        last_applied_at: Some(opts.now_unix),
        last_result: "applied".to_owned(),
        rolled_back: false,
        error_code: None,
    };
    let status_write_err = write_status_snapshot(&cfg.status_file, &status).err().map(|err| err.code());

    let installed_map: BTreeMap<String, Sha256Hex> = swapped
        .iter()
        .filter_map(|s| verified.manifest.binaries.get(&s.name).map(|b| (s.name.clone(), b.sha256.clone())))
        .collect();
    let installed_val = Value::Object(installed_map.into_iter().map(|(k, v)| (k, Value::from(v.as_str()))).collect());

    let mut out_map = map_of([
        ("status", Value::from("applied")),
        ("execution", Value::from("applied")),
        ("previous_version", Value::from(opts.current_version.tag())),
        ("version", Value::from(chosen.tag())),
        ("commit", Value::from(verified.manifest.commit)),
        ("target", Value::from(opts.target_triple)),
        ("signing_key_fingerprint", Value::from(verified.signature.fingerprint)),
        ("installed_binaries", installed_val),
        ("restarted_services", Value::from(restarted.into_iter().map(Value::from).collect::<Vec<_>>())),
        (
            "next_sensor_step",
            Value::from(
                "spudctl fleet upgrade --list <fleet-file> --machine <machine> (plan first, then --apply one sensor at a time with measured RSS fit)",
            ),
        ),
    ]);
    if let Some(code) = status_write_err {
        out_map.insert("status_write_error".into(), Value::from(code));
    }
    Ok(Value::Object(out_map))
}

fn profile_compatible(configured: UpdateProfile, manifest_profile: &str) -> bool {
    match configured {
        UpdateProfile::Manager => matches!(manifest_profile, "manager" | "full"),
        UpdateProfile::Sensor => matches!(manifest_profile, "sensor" | "full"),
        UpdateProfile::Full => manifest_profile == "full",
    }
}

fn mandatory_binaries(profile: UpdateProfile) -> &'static [&'static str] {
    match profile {
        UpdateProfile::Manager => &["spudd"],
        UpdateProfile::Sensor => &["spud-agent"],
        UpdateProfile::Full => &["spudd", "spud-agent"],
    }
}

/// Whether a persisted status snapshot represents an unresolved rollback/incomplete recovery that
/// subsequent checks, up-to-date runs, or rehearsal failures must preserve until confirmed recovery.
pub fn has_unresolved_rollback(prev: &UpdateStatus) -> bool {
    prev.rolled_back || prev.last_result == "rollback_incomplete"
}

/// Whether a prior attempt specifically left recovery incomplete (`rollback_incomplete`), so a
/// subsequent failed attempt must never downgrade `rollback_incomplete` to `rolled_back` (whereas
/// two consecutive failed updates that each cleanly recover both legitimately report `rolled_back`).
pub fn has_prior_incomplete_recovery(prev: &UpdateStatus) -> bool {
    prev.last_result == "rollback_incomplete"
}

pub(crate) struct UpdateLock {
    _lock: nix::fcntl::Flock<fs::File>,
}

struct UpdateLocks {
    _locks: Vec<UpdateLock>,
}

fn acquire_update_lock(dir: &Path) -> Result<UpdateLock> {
    let lock_path = dir.join(".update.lock");
    if let Ok(m) = fs::symlink_metadata(&lock_path) {
        ensure(!m.file_type().is_symlink() && m.is_file(), "update_lock_unsafe")?;
    }
    let pmeta = fs::symlink_metadata(dir).map_err(|_| rej("update_lock_open_failed"))?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|_| rej("update_lock_open_failed"))?;
    // When running as root (e.g. `spudguard-auto-update.service`) inside a non-root service's
    // private directory (e.g. `spudguard-shadow` `/var/lib/spudguard-shadow-reports`), match the
    // parent directory's owner/group so `spudguard-update-check.service` can open the same lock.
    let me = nix::unistd::geteuid();
    if me.is_root() && pmeta.uid() != me.as_raw() {
        nix::unistd::fchown(
            &file,
            Some(nix::unistd::Uid::from_raw(pmeta.uid())),
            Some(nix::unistd::Gid::from_raw(pmeta.gid())),
        )
        .map_err(|_| rej("update_lock_chown_failed"))?;
    }
    let locked = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
        .map_err(|_| rej("update_already_running"))?;
    Ok(UpdateLock { _lock: locked })
}

pub(crate) fn acquire_status_lock(status_file: &Path) -> Result<UpdateLock> {
    let parent = status_file.parent().ok_or_else(|| rej("update_status_path_invalid"))?;
    ensure_dir_mode(parent, 0o700)?;
    acquire_update_lock(parent)
}

fn acquire_install_locks(cfg: &UpdateConfig) -> Result<UpdateLocks> {
    ensure_dir_mode(&cfg.staging_dir, 0o700)?;
    ensure_dir_mode(&cfg.bin_dir, 0o755)?;
    ensure_dir_mode(&cfg.libexec_dir, 0o755)?;
    let mut dirs = std::collections::BTreeSet::new();
    for raw in [&cfg.staging_dir, &cfg.bin_dir, &cfg.libexec_dir] {
        let canon = fs::canonicalize(raw).unwrap_or_else(|_| raw.to_path_buf());
        dirs.insert(canon);
    }
    if let Some(parent) = cfg.status_file.parent() {
        ensure_dir_mode(parent, 0o700)?;
        let canon = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        dirs.insert(canon);
    }
    let mut locks = Vec::with_capacity(dirs.len());
    for dir in dirs {
        locks.push(acquire_update_lock(&dir)?);
    }
    Ok(UpdateLocks { _locks: locks })
}

struct SwappedBinary {
    name: String,
    dest: PathBuf,
    backup: Option<(PathBuf, Sha256Hex)>,
}

fn backup_path_for(dest: &Path, tag: &str, tx_id: &str) -> PathBuf {
    let fname = dest.file_name().and_then(|n| n.to_str()).unwrap_or("binary");
    dest.with_file_name(format!("{fname}.before-{tag}-{tx_id}"))
}

fn rollback_binaries(swapped: &[SwappedBinary]) -> bool {
    let mut all_ok = true;
    for item in swapped.iter().rev() {
        match &item.backup {
            Some((bak, expected)) => {
                if copy_atomic_mode(bak, &item.dest, 0o755).is_err() {
                    all_ok = false;
                    continue;
                }
                let verified =
                    fs::read(&item.dest).ok().is_some_and(|b| spud_proto::digest::sha256_hex(&b) == *expected);
                if !verified {
                    all_ok = false;
                }
            }
            None => match fs::remove_file(&item.dest) {
                Ok(()) => {
                    if let Some(parent) = item.dest.parent()
                        && spud_store::fs::sync_dir(parent).is_err()
                    {
                        all_ok = false;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => all_ok = false,
            },
        }
    }
    all_ok
}

fn copy_atomic_rename_only(src: &Path, dest: &Path, mode: u32) -> Result<()> {
    let parent = dest.parent().ok_or_else(|| rej("update_dest_invalid"))?;
    let fname = dest.file_name().and_then(|n| n.to_str()).ok_or_else(|| rej("update_dest_invalid"))?;
    let mut nonce = [0u8; 6];
    getrandom::getrandom(&mut nonce).map_err(|_| rej("update_random_failed"))?;
    let tmp = parent.join(format!(".{fname}.tmp-{}-{}", std::process::id(), hex::encode(nonce)));
    let data = fs::read(src)?;
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(&tmp)?;
    out.write_all(&data)?;
    out.sync_all()?;
    drop(out);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn copy_atomic_mode(src: &Path, dest: &Path, mode: u32) -> Result<()> {
    let parent = dest.parent().ok_or_else(|| rej("update_dest_invalid"))?;
    copy_atomic_rename_only(src, dest, mode)?;
    spud_store::fs::sync_dir(parent)?;
    Ok(())
}

fn ensure_dir_mode(path: &Path, mode: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) => ensure(m.is_dir() && !m.file_type().is_symlink(), "update_dir_invalid"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new().recursive(true).mode(mode).create(path)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Current Unix wall-clock timestamp in seconds.
pub fn now_unix_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::update::fetch::LocalDirSource;
    use crate::update::verify::tests::{build_ustar_gz, sign_sshsig};
    use ed25519_dalek::SigningKey;

    struct FakeOps {
        active: Vec<String>,
        rehearse_ok: bool,
        fail_health_once: bool,
        restarts: Vec<String>,
        rehearsed: usize,
    }

    impl ServiceOps for FakeOps {
        fn rehearse_manager(&mut self, _staged: &Path, _state: &Path, _site: &Path, _scratch: &Path) -> Result<()> {
            self.rehearsed += 1;
            if self.rehearse_ok { Ok(()) } else { Err(rej("update_rehearse_failed")) }
        }
        fn is_active(&mut self, service: &str) -> Result<bool> {
            Ok(self.active.iter().any(|s| s == service))
        }
        fn restart(&mut self, service: &str) -> Result<()> {
            self.restarts.push(service.to_owned());
            Ok(())
        }
        fn wait_healthy(&mut self, _service: &str, _timeout: Duration) -> Result<()> {
            if self.fail_health_once {
                self.fail_health_once = false;
                return Err(rej("update_service_unhealthy"));
            }
            Ok(())
        }
    }

    pub(crate) fn make_signed_release_dir(dir: &Path, version: &str, spudd_bytes: &[u8]) -> AllowedSigner {
        let target = "x86_64-unknown-linux-gnu";
        let bin_sha = spud_proto::digest::sha256_hex(spudd_bytes);
        let tar_gz = build_ustar_gz(&[
            (&format!("spudguard-{version}-{target}/"), b'5', 0o755, b""),
            (&format!("spudguard-{version}-{target}/bin/"), b'5', 0o755, b""),
            (&format!("spudguard-{version}-{target}/bin/spudd"), b'0', 0o755, spudd_bytes),
        ]);
        let gz_sha = spud_proto::digest::sha256_hex(&tar_gz);
        let tar_name = format!("spudguard-{version}-{target}.tar.gz");
        let manifest_name = format!("RELEASE_MANIFEST-{target}.json");
        let manifest = serde_json::json!({
            "schema": crate::update::verify::RELEASE_MANIFEST_SCHEMA,
            "version": version,
            "commit": "a".repeat(40),
            "target": target,
            "profile": "manager",
            "archive": { "filename": tar_name, "sha256": gz_sha.as_str(), "size": tar_gz.len() },
            "binaries": [{ "name": "spudd", "sha256": bin_sha.as_str(), "size": spudd_bytes.len() }]
        })
        .to_string();
        let manifest_sha = spud_proto::digest::sha256_hex(manifest.as_bytes());
        let sums = format!("{}  {manifest_name}\n{}  {tar_name}\n", manifest_sha.as_str(), gz_sha.as_str());
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let (signer, sig) = sign_sshsig(&sk, crate::update::verify::RELEASE_SIGNER_NAMESPACE, sums.as_bytes());
        fs::write(dir.join(&tar_name), &tar_gz).unwrap();
        fs::write(dir.join(&manifest_name), manifest.as_bytes()).unwrap();
        fs::write(dir.join("SHA256SUMS"), sums.as_bytes()).unwrap();
        fs::write(dir.join("SHA256SUMS.sig"), &sig).unwrap();
        signer
    }

    fn base_cfg(tmp: &Path) -> UpdateConfig {
        let bin_dir = tmp.join("bin");
        fs::DirBuilder::new().mode(0o755).create(&bin_dir).unwrap();
        fs::write(bin_dir.join("spudd"), b"OLD-SPUDD-1.0.2").unwrap();
        fs::set_permissions(bin_dir.join("spudd"), fs::Permissions::from_mode(0o755)).unwrap();
        let state = tmp.join("state");
        let site = tmp.join("site.toml");
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        fs::write(&site, b"[collector]\nid = \"c1\"\n").unwrap();
        UpdateConfig {
            auto_update: false,
            channel: UpdateChannel::Stable,
            allow_major: false,
            profile: UpdateProfile::Manager,
            bin_dir: bin_dir.clone(),
            libexec_dir: bin_dir,
            staging_dir: tmp.join("staging"),
            status_file: tmp.join("update-status.json"),
            site_config: Some(site),
            manager_state: Some(state),
            maintenance_window_utc: Some("03:00-05:00".into()),
            health_timeout_seconds: 15,
            rehearse_before_apply: true,
            preserve_gateway: true,
            ..UpdateConfig::default()
        }
    }

    #[test]
    fn maintenance_window_handles_same_day_and_overnight_utc() {
        let w = MaintenanceWindow::parse("03:00-05:00").unwrap();
        assert!(w.contains_unix(3 * 3600 + 60));
        assert!(!w.contains_unix(5 * 3600));
        let overnight = MaintenanceWindow::parse("23:00-02:00").unwrap();
        assert!(overnight.contains_unix(23 * 3600 + 1800));
        assert!(overnight.contains_unix(3600));
        assert!(!overnight.contains_unix(12 * 3600));
    }

    #[test]
    fn dry_run_apply_rehearsal_failure_and_auto_rollback_all_hold_invariants() {
        let tmp = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let rel_dir = tmp.path().join("release");
        fs::DirBuilder::new().mode(0o700).create(&rel_dir).unwrap();
        let signer = make_signed_release_dir(&rel_dir, "v1.0.3", b"NEW-SPUDD-1.0.3");
        let source = LocalDirSource::new(rel_dir).unwrap();
        let cfg = base_cfg(tmp.path());
        let cur = SemVer::parse("1.0.2").unwrap();

        // 1. Dry-run never mutates live binary or restarts services.
        let mut ops = FakeOps {
            active: vec!["spudguard-shadow.service".into()],
            rehearse_ok: true,
            fail_health_once: false,
            restarts: Vec::new(),
            rehearsed: 0,
        };
        let planned = apply_update(
            &cfg,
            &source,
            &mut ops,
            &ApplyOptions {
                current_version: &cur,
                target_version: None,
                target_triple: "x86_64-unknown-linux-gnu",
                signers: std::slice::from_ref(&signer),
                auto_mode: false,
                allow_downgrade: false,
                include_gateway: false,
                apply: false,
                now_unix: 4 * 3600,
            },
        )
        .unwrap();
        assert_eq!(planned.get("status").and_then(Value::as_str), Some("planned"));
        assert_eq!(fs::read(cfg.bin_dir.join("spudd")).unwrap(), b"OLD-SPUDD-1.0.2");
        assert!(ops.restarts.is_empty());

        // 2. Auto-mode refuses when auto_update = false, and refuses outside maintenance window.
        let err = apply_update(
            &cfg,
            &source,
            &mut ops,
            &ApplyOptions {
                current_version: &cur,
                target_version: None,
                target_triple: "x86_64-unknown-linux-gnu",
                signers: std::slice::from_ref(&signer),
                auto_mode: true,
                allow_downgrade: false,
                include_gateway: false,
                apply: true,
                now_unix: 4 * 3600,
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), "update_auto_disabled");

        let mut auto_cfg = cfg.clone();
        auto_cfg.auto_update = true;
        let err = apply_update(
            &auto_cfg,
            &source,
            &mut ops,
            &ApplyOptions {
                current_version: &cur,
                target_version: None,
                target_triple: "x86_64-unknown-linux-gnu",
                signers: std::slice::from_ref(&signer),
                auto_mode: true,
                allow_downgrade: false,
                include_gateway: false,
                apply: true,
                now_unix: 12 * 3600,
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), "update_outside_maintenance_window");

        // 3. Rehearsal failure aborts BEFORE modifying any live binary.
        ops.rehearse_ok = false;
        let err = apply_update(
            &cfg,
            &source,
            &mut ops,
            &ApplyOptions {
                current_version: &cur,
                target_version: None,
                target_triple: "x86_64-unknown-linux-gnu",
                signers: std::slice::from_ref(&signer),
                auto_mode: false,
                allow_downgrade: false,
                include_gateway: false,
                apply: true,
                now_unix: 4 * 3600,
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), "update_rehearse_failed");
        assert_eq!(fs::read(cfg.bin_dir.join("spudd")).unwrap(), b"OLD-SPUDD-1.0.2");
        assert!(ops.restarts.is_empty());

        // 4. Unhealthy service after swap triggers automatic rollback to OLD binary!
        ops.rehearse_ok = true;
        ops.fail_health_once = true;
        let rb = apply_update(
            &cfg,
            &source,
            &mut ops,
            &ApplyOptions {
                current_version: &cur,
                target_version: None,
                target_triple: "x86_64-unknown-linux-gnu",
                signers: std::slice::from_ref(&signer),
                auto_mode: false,
                allow_downgrade: false,
                include_gateway: false,
                apply: true,
                now_unix: 4 * 3600,
            },
        )
        .unwrap();
        assert_eq!(rb.get("status").and_then(Value::as_str), Some("rolled_back"));
        assert_eq!(rb.get("rollback_services_healthy").and_then(Value::as_bool), Some(true));
        assert_eq!(fs::read(cfg.bin_dir.join("spudd")).unwrap(), b"OLD-SPUDD-1.0.2");
        assert_eq!(ops.restarts.len(), 2, "initial restart + rollback restart");

        // 5. Healthy apply swaps binary, preserves backup, writes status snapshot, leaves gateway untouched.
        ops.restarts.clear();
        let ok = apply_update(
            &auto_cfg,
            &source,
            &mut ops,
            &ApplyOptions {
                current_version: &cur,
                target_version: None,
                target_triple: "x86_64-unknown-linux-gnu",
                signers: std::slice::from_ref(&signer),
                auto_mode: true,
                allow_downgrade: false,
                include_gateway: false,
                apply: true,
                now_unix: 4 * 3600,
            },
        )
        .unwrap();
        assert_eq!(ok.get("status").and_then(Value::as_str), Some("applied"));
        assert_eq!(fs::read(cfg.bin_dir.join("spudd")).unwrap(), b"NEW-SPUDD-1.0.3");
        let backup_found = fs::read_dir(&cfg.bin_dir).unwrap().filter_map(|e| e.ok()).any(|e| {
            e.file_name().to_string_lossy().starts_with("spudd.before-v1.0.3-")
                && fs::read(e.path()).unwrap() == b"OLD-SPUDD-1.0.2"
        });
        assert!(backup_found, "transaction-unique backup must hold OLD-SPUDD-1.0.2");
        assert_eq!(ops.restarts, vec!["spudguard-shadow.service"]);
        let saved: UpdateStatus = serde_json::from_slice(&fs::read(&cfg.status_file).unwrap()).unwrap();
        assert_eq!(saved.schema, UPDATE_STATUS_SCHEMA);
        assert_eq!(saved.current_version, "v1.0.3");
        assert_eq!(saved.last_result, "applied");
        assert!(!saved.rolled_back);
    }

    #[test]
    fn failed_restart_is_still_recovered_and_profile_mismatch_and_lock_are_enforced() {
        let tmp = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let rel_dir = tmp.path().join("release");
        fs::DirBuilder::new().mode(0o700).create(&rel_dir).unwrap();
        let signer = make_signed_release_dir(&rel_dir, "v1.0.3", b"NEW-SPUDD-1.0.3");
        let source = LocalDirSource::new(rel_dir).unwrap();
        let cfg = base_cfg(tmp.path());
        let cur = SemVer::parse("1.0.2").unwrap();

        // H1: A restart that fails on the first attempt must STILL be retried during rollback.
        struct FailRestartOnce {
            failed_once: bool,
            restarts: Vec<String>,
        }
        impl ServiceOps for FailRestartOnce {
            fn rehearse_manager(&mut self, _: &Path, _: &Path, _: &Path, _: &Path) -> Result<()> {
                Ok(())
            }
            fn is_active(&mut self, svc: &str) -> Result<bool> {
                Ok(svc == "spudguard-shadow.service")
            }
            fn restart(&mut self, svc: &str) -> Result<()> {
                self.restarts.push(svc.to_owned());
                if !self.failed_once {
                    self.failed_once = true;
                    return Err(rej("update_service_restart_failed"));
                }
                Ok(())
            }
            fn wait_healthy(&mut self, _: &str, _: Duration) -> Result<()> {
                Ok(())
            }
        }
        let mut fops = FailRestartOnce { failed_once: false, restarts: Vec::new() };
        let rb = apply_update(
            &cfg,
            &source,
            &mut fops,
            &ApplyOptions {
                current_version: &cur,
                target_version: None,
                target_triple: "x86_64-unknown-linux-gnu",
                signers: std::slice::from_ref(&signer),
                auto_mode: false,
                allow_downgrade: false,
                include_gateway: false,
                apply: true,
                now_unix: 4 * 3600,
            },
        )
        .unwrap();
        assert_eq!(rb.get("status").and_then(Value::as_str), Some("rolled_back"));
        assert_eq!(rb.get("rollback_binaries_restored").and_then(Value::as_bool), Some(true));
        assert_eq!(rb.get("rollback_services_healthy").and_then(Value::as_bool), Some(true));
        assert_eq!(fops.restarts.len(), 2, "failed restart MUST be retried on rollback");
        assert_eq!(fs::read(cfg.bin_dir.join("spudd")).unwrap(), b"OLD-SPUDD-1.0.2");

        // H3: Sensor profile rejects a manager-only manifest.
        let mut sensor_cfg = cfg.clone();
        sensor_cfg.profile = UpdateProfile::Sensor;
        let err = apply_update(
            &sensor_cfg,
            &source,
            &mut fops,
            &ApplyOptions {
                current_version: &cur,
                target_version: None,
                target_triple: "x86_64-unknown-linux-gnu",
                signers: std::slice::from_ref(&signer),
                auto_mode: false,
                allow_downgrade: false,
                include_gateway: false,
                apply: true,
                now_unix: 4 * 3600,
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), "update_profile_mismatch");

        // H4: Default destinations align with shipped units (spud-agent -> bin_dir, spudd/spud-flowd -> libexec_dir).
        let def = UpdateConfig::default();
        assert_eq!(def.dest_path_for("spud-agent"), PathBuf::from("/usr/local/bin/spud-agent"));
        assert_eq!(def.dest_path_for("spudd"), PathBuf::from("/usr/local/libexec/spudguard/spudd"));
        assert_eq!(def.dest_path_for("spud-flowd"), PathBuf::from("/usr/local/libexec/spudguard/spud-flowd"));

        // H5: Exclusive lock blocks concurrent apply run even when another config uses a different staging_dir
        // but shares the same destination bin_dir.
        let _held_bin = acquire_update_lock(&cfg.bin_dir).unwrap();
        let mut alt_stage_cfg = cfg.clone();
        alt_stage_cfg.staging_dir = tmp.path().join("other-staging");
        let err = apply_update(
            &alt_stage_cfg,
            &source,
            &mut fops,
            &ApplyOptions {
                current_version: &cur,
                target_version: None,
                target_triple: "x86_64-unknown-linux-gnu",
                signers: std::slice::from_ref(&signer),
                auto_mode: false,
                allow_downgrade: false,
                include_gateway: false,
                apply: true,
                now_unix: 4 * 3600,
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), "update_already_running");
        drop(_held_bin);

        // Blocker C: Rehearsal failure after an unresolved rollback_incomplete must NOT overwrite recovery status.
        let mut incomplete_status: UpdateStatus = serde_json::from_slice(&fs::read(&cfg.status_file).unwrap()).unwrap();
        incomplete_status.last_result = "rollback_incomplete".to_owned();
        incomplete_status.rolled_back = true;
        incomplete_status.error_code = Some("update_service_unhealthy".to_owned());
        write_status_snapshot(&cfg.status_file, &incomplete_status).unwrap();
        struct FailRehearseOps;
        impl ServiceOps for FailRehearseOps {
            fn rehearse_manager(&mut self, _: &Path, _: &Path, _: &Path, _: &Path) -> Result<()> {
                Err(rej("update_rehearse_failed"))
            }
            fn is_active(&mut self, _: &str) -> Result<bool> {
                Ok(true)
            }
            fn restart(&mut self, _: &str) -> Result<()> {
                Ok(())
            }
            fn wait_healthy(&mut self, _: &str, _: Duration) -> Result<()> {
                Ok(())
            }
        }
        let mut fail_reh = FailRehearseOps;
        let err = apply_update(
            &cfg,
            &source,
            &mut fail_reh,
            &ApplyOptions {
                current_version: &cur,
                target_version: None,
                target_triple: "x86_64-unknown-linux-gnu",
                signers: std::slice::from_ref(&signer),
                auto_mode: false,
                allow_downgrade: false,
                include_gateway: false,
                apply: true,
                now_unix: 4 * 3600,
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), "update_rehearse_failed");
        let preserved: UpdateStatus = serde_json::from_slice(&fs::read(&cfg.status_file).unwrap()).unwrap();
        assert_eq!(preserved.last_result, "rollback_incomplete");
        assert!(preserved.rolled_back);

        // Wave 58: Missing status parent created by acquire_status_lock must have 0700 mode so
        // write_status_snapshot succeeds under a conventional 0022 umask.
        let fresh_status = tmp.path().join("fresh-status-dir").join("update-status.json");
        let _slock = acquire_status_lock(&fresh_status).unwrap();
        let mode = fs::symlink_metadata(fresh_status.parent().unwrap()).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o700, "status dir must be created 0700");
        write_status_snapshot(&fresh_status, &preserved).unwrap();
    }
}
