//! Signed release self-update and opt-in auto-update (`spudctl update`).
//!
//! Subcommands:
//! - `spudctl update check [--config FILE] [--source-dir DIR] [--target TRIPLE] [--channel stable|prerelease] [--current VERSION] [--status-file FILE]`
//! - `spudctl update verify --source-dir DIR --version vX.Y.Z [--target TRIPLE] [--allowed-signers FILE]`
//! - `spudctl update download --version vX.Y.Z --out DIR [--config FILE] [--source-dir DIR] [--target TRIPLE] [--allowed-signers FILE]`
//! - `spudctl update apply [--config FILE] [--source-dir DIR] [--version vX.Y.Z] [--auto] [--allow-downgrade] [--include-gateway] [--apply]`
//! - `spudctl update status --status-file FILE`
//! - `spudctl update render-units [--config FILE]`
pub mod apply;
pub mod fetch;
pub mod verify;

use crate::error::{Result, ensure, rej};
use apply::{
    ApplyOptions, SystemdOps, UPDATE_STATUS_SCHEMA, UpdateChannel, UpdateConfig, UpdateStatus, apply_update,
    now_unix_secs, read_existing_status, verify_and_extract, write_status_snapshot,
};
use fetch::{GitHubReleaseSource, LocalDirSource, ReleaseSource};
use spud_proto::{Value, map_of};
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use verify::{AllowedSigner, PINNED_RELEASE_KEY_FINGERPRINT, SemVer, parse_allowed_signers, pinned_release_signers};

/// Usage summary printed by `spudctl update --help`.
pub const USAGE: &str = "\
Rule: a command that changes something prints its plan and changes nothing unless given --apply.
spudctl update check [--config FILE] [--source-dir DIR] [--target TRIPLE] [--channel stable|prerelease] [--current VERSION] [--status-file FILE]
spudctl update verify --source-dir DIR --version vX.Y.Z [--target TRIPLE] [--allowed-signers FILE]
spudctl update download --version vX.Y.Z --out DIR [--config FILE] [--source-dir DIR] [--target TRIPLE] [--allowed-signers FILE]
spudctl update apply [--config FILE] [--source-dir DIR] [--version vX.Y.Z] [--target TRIPLE] [--auto] [--allow-downgrade] [--include-gateway] [--apply]
spudctl update status --status-file FILE
spudctl update render-units [--config FILE]";

/// Host target triple compiled into this `spudctl` binary.
pub fn host_target_triple() -> &'static str {
    if cfg!(target_arch = "aarch64") { "aarch64-unknown-linux-gnu" } else { "x86_64-unknown-linux-gnu" }
}

fn validate_target_triple(raw: &str) -> Result<&'static str> {
    match raw {
        "x86_64-unknown-linux-gnu" => Ok("x86_64-unknown-linux-gnu"),
        "aarch64-unknown-linux-gnu" => Ok("aarch64-unknown-linux-gnu"),
        _ => Err(rej("update_target_unsupported")),
    }
}

/// Dispatch `spudctl update ...` CLI arguments (excluding the leading `"update"`).
pub fn execute(args: &[String]) -> Result<Value> {
    let Some((verb, rest)) = args.split_first() else {
        return Err(rej("invalid_arguments"));
    };
    if verb == "--help" || verb == "-h" {
        return Ok(Value::String(USAGE.to_owned()));
    }
    match verb.as_str() {
        "check" => cmd_check(rest),
        "verify" => cmd_verify(rest),
        "download" => cmd_download(rest),
        "apply" => cmd_apply(rest),
        "status" => cmd_status(rest),
        "render-units" => cmd_render_units(rest),
        _ => Err(rej("unsupported_command")),
    }
}

#[derive(Default)]
struct CliFlags {
    config: Option<PathBuf>,
    source_dir: Option<PathBuf>,
    version: Option<String>,
    current: Option<String>,
    target: Option<String>,
    channel: Option<String>,
    allowed_signers: Option<PathBuf>,
    status_file: Option<PathBuf>,
    out_dir: Option<PathBuf>,
    auto_mode: bool,
    allow_downgrade: bool,
    include_gateway: bool,
    apply: bool,
    plan: bool,
}

fn parse_flags(args: &[String]) -> Result<CliFlags> {
    let mut f = CliFlags::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args.get(i).ok_or_else(|| rej("invalid_arguments"))?;
        ensure(arg.len() <= 4096, "invalid_arguments")?;
        let next_val = |idx: &mut usize| -> Result<String> {
            *idx += 1;
            let v = args.get(*idx).ok_or_else(|| rej("invalid_arguments"))?;
            ensure(!v.is_empty() && v.len() <= 4096, "invalid_arguments")?;
            Ok(v.clone())
        };
        match arg.as_str() {
            "--config" => f.config = Some(PathBuf::from(next_val(&mut i)?)),
            "--source-dir" => f.source_dir = Some(PathBuf::from(next_val(&mut i)?)),
            "--version" => f.version = Some(next_val(&mut i)?),
            "--current" => f.current = Some(next_val(&mut i)?),
            "--target" => f.target = Some(next_val(&mut i)?),
            "--channel" => f.channel = Some(next_val(&mut i)?),
            "--allowed-signers" => f.allowed_signers = Some(PathBuf::from(next_val(&mut i)?)),
            "--status-file" => f.status_file = Some(PathBuf::from(next_val(&mut i)?)),
            "--out" => f.out_dir = Some(PathBuf::from(next_val(&mut i)?)),
            "--auto" => f.auto_mode = true,
            "--allow-downgrade" => f.allow_downgrade = true,
            "--include-gateway" => f.include_gateway = true,
            "--apply" => f.apply = true,
            "--plan" => f.plan = true,
            _ => return Err(rej("invalid_arguments")),
        }
        i += 1;
    }
    ensure(!(f.apply && f.plan), "invalid_arguments")?;
    Ok(f)
}

fn load_signers(override_path: Option<&Path>, cfg_path: Option<&Path>) -> Result<Vec<AllowedSigner>> {
    let chosen = override_path.or(cfg_path);
    match chosen {
        Some(p) => {
            ensure(p.is_absolute(), "absolute_path_required")?;
            let bytes = fetch::read_regular_bounded(p, 64 * 1024)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| rej("update_allowed_signers_invalid"))?;
            parse_allowed_signers(text)
        }
        None => pinned_release_signers(),
    }
}

fn load_cfg_or_default(path: Option<&Path>) -> Result<UpdateConfig> {
    match path {
        Some(p) => UpdateConfig::load(p),
        None => Ok(UpdateConfig::default()),
    }
}

enum SourceKind {
    Local(LocalDirSource),
    Remote(GitHubReleaseSource),
}

impl ReleaseSource for SourceKind {
    fn latest_release(&self, include_prerelease: bool) -> Result<fetch::ReleaseInfo> {
        match self {
            SourceKind::Local(s) => s.latest_release(include_prerelease),
            SourceKind::Remote(s) => s.latest_release(include_prerelease),
        }
    }
    fn download_assets(&self, version: &SemVer, target: &str) -> Result<fetch::DownloadedAssets> {
        match self {
            SourceKind::Local(s) => s.download_assets(version, target),
            SourceKind::Remote(s) => s.download_assets(version, target),
        }
    }
}

fn make_source(flags: &CliFlags, cfg: &UpdateConfig) -> Result<SourceKind> {
    if let Some(dir) = &flags.source_dir {
        Ok(SourceKind::Local(LocalDirSource::new(dir.clone())?))
    } else {
        Ok(SourceKind::Remote(GitHubReleaseSource {
            repo: cfg.repo.clone(),
            base_url: cfg.base_url.clone(),
            allow_private_mirror: cfg.allow_private_mirror,
            ca_file: cfg.ca_file.clone(),
            timeout: Duration::from_secs(60),
        }))
    }
}

fn cmd_check(args: &[String]) -> Result<Value> {
    let flags = parse_flags(args)?;
    let mut cfg = load_cfg_or_default(flags.config.as_deref())?;
    if let Some(ch) = &flags.channel {
        cfg.channel = UpdateChannel::parse(ch)?;
    }
    if let Some(sf) = &flags.status_file {
        ensure(sf.is_absolute(), "absolute_path_required")?;
        cfg.status_file = sf.clone();
    }
    let current = match &flags.current {
        Some(v) => SemVer::parse(v)?,
        None => SemVer::parse(env!("CARGO_PKG_VERSION"))?,
    };
    let target = match &flags.target {
        Some(t) => validate_target_triple(t)?,
        None => host_target_triple(),
    };
    let signers = load_signers(flags.allowed_signers.as_deref(), cfg.allowed_signers.as_deref())?;
    if flags.plan {
        return Ok(Value::Object(map_of([
            ("status", Value::from("planned")),
            ("action", Value::from("check")),
            ("execution", Value::from("none")),
            ("current_version", Value::from(current.tag())),
            ("channel", Value::from(cfg.channel.as_str())),
            ("target", Value::from(target)),
        ])));
    }
    let source = make_source(&flags, &cfg)?;
    let latest = source.latest_release(cfg.channel == UpdateChannel::Prerelease)?;
    let available = latest.version > current;
    let now = now_unix_secs();
    let signer_fp =
        signers.first().map_or_else(|| PINNED_RELEASE_KEY_FINGERPRINT.to_owned(), |s| s.fingerprint.clone());

    let latest_tag = latest.version.tag();
    let should_write = !flags.plan && (flags.status_file.is_some() || flags.config.is_some());
    let _status_lock = if should_write { Some(apply::acquire_status_lock(&cfg.status_file)?) } else { None };
    let prev = read_existing_status(&cfg.status_file);
    let preserve_rollback = prev.as_ref().is_some_and(apply::has_unresolved_rollback);
    let status = UpdateStatus {
        schema: UPDATE_STATUS_SCHEMA.to_owned(),
        authority: "none".to_owned(),
        current_version: current.tag(),
        latest_version: Some(latest_tag.clone()),
        update_available: available,
        channel: cfg.channel.as_str().to_owned(),
        profile: cfg.profile.as_str().to_owned(),
        auto_update_enabled: cfg.auto_update,
        maintenance_window_utc: cfg.maintenance_window_utc.clone(),
        target: target.to_owned(),
        signing_key_fingerprint: signer_fp.clone(),
        checked_at: now,
        last_applied_version: prev.as_ref().and_then(|p| p.last_applied_version.clone()),
        last_applied_at: prev.as_ref().and_then(|p| p.last_applied_at),
        last_result: if preserve_rollback {
            prev.as_ref().map_or_else(|| "rollback_incomplete".to_owned(), |p| p.last_result.clone())
        } else if available {
            "update_available".to_owned()
        } else {
            "up_to_date".to_owned()
        },
        rolled_back: preserve_rollback,
        error_code: if preserve_rollback { prev.as_ref().and_then(|p| p.error_code.clone()) } else { None },
    };
    if should_write {
        write_status_snapshot(&cfg.status_file, &status)?;
    }
    Ok(Value::Object(map_of([
        ("status", Value::from(if available { "update_available" } else { "up_to_date" })),
        ("execution", Value::from("none")),
        ("current_version", Value::from(current.tag())),
        ("latest_version", Value::from(latest_tag)),
        ("update_available", Value::from(available)),
        ("channel", Value::from(cfg.channel.as_str())),
        ("target", Value::from(target)),
        ("auto_update_enabled", Value::from(cfg.auto_update)),
        ("signing_key_fingerprint", Value::from(signer_fp)),
        ("checked_at", Value::from(now)),
    ])))
}

struct PrivateScratchDir {
    path: PathBuf,
}

impl PrivateScratchDir {
    fn create(prefix: &str) -> Result<Self> {
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| rej("update_random_failed"))?;
        let path = std::env::temp_dir().join(format!("{prefix}{}", hex::encode(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cmd_verify(args: &[String]) -> Result<Value> {
    let flags = parse_flags(args)?;
    let dir = flags.source_dir.ok_or_else(|| rej("invalid_arguments"))?;
    let ver_str = flags.version.ok_or_else(|| rej("invalid_arguments"))?;
    let version = SemVer::parse(&ver_str)?;
    let target = match &flags.target {
        Some(t) => validate_target_triple(t)?,
        None => host_target_triple(),
    };
    if flags.plan {
        return Ok(Value::Object(map_of([
            ("status", Value::from("planned")),
            ("action", Value::from("verify")),
            ("execution", Value::from("none")),
            ("version", Value::from(version.tag())),
            ("target", Value::from(target)),
            ("source_dir", Value::from(dir.display().to_string())),
        ])));
    }
    let signers = load_signers(flags.allowed_signers.as_deref(), None)?;
    let source = LocalDirSource::new(dir)?;
    let assets = source.download_assets(&version, target)?;
    let tmp = PrivateScratchDir::create("spudctl-verify-")?;
    let verified = verify_and_extract(&assets, &signers, tmp.path())?;
    Ok(Value::Object(map_of([
        ("status", Value::from("verified")),
        ("execution", Value::from("none")),
        ("version", Value::from(verified.manifest.version)),
        ("commit", Value::from(verified.manifest.commit)),
        ("target", Value::from(verified.manifest.target)),
        ("profile", Value::from(verified.manifest.profile)),
        ("signer_principal", Value::from(verified.signature.principal)),
        ("signing_key_fingerprint", Value::from(verified.signature.fingerprint)),
        ("sums_sha256", Value::from(verified.signature.sums_sha256.as_str())),
        ("binaries_verified", Value::from(verified.extracted.binaries.len())),
        ("total_files", Value::from(verified.extracted.total_files)),
    ])))
}

fn cmd_download(args: &[String]) -> Result<Value> {
    let flags = parse_flags(args)?;
    let cfg = load_cfg_or_default(flags.config.as_deref())?;
    let ver_str = flags.version.as_deref().ok_or_else(|| rej("invalid_arguments"))?;
    let version = SemVer::parse(ver_str)?;
    let out_dir = flags.out_dir.as_ref().ok_or_else(|| rej("invalid_arguments"))?;
    ensure(out_dir.is_absolute(), "absolute_path_required")?;
    let target = match &flags.target {
        Some(t) => validate_target_triple(t)?,
        None => host_target_triple(),
    };
    let signers = load_signers(flags.allowed_signers.as_deref(), cfg.allowed_signers.as_deref())?;
    if flags.plan {
        return Ok(Value::Object(map_of([
            ("status", Value::from("planned")),
            ("execution", Value::from("none")),
            ("version", Value::from(version.tag())),
            ("target", Value::from(target)),
            ("out_dir", Value::from(out_dir.to_string_lossy().as_ref())),
        ])));
    }
    let source = make_source(&flags, &cfg)?;
    let assets = source.download_assets(&version, target)?;

    // Verify before saving to out_dir so unverified bytes never land in the destination.
    let tmp = PrivateScratchDir::create("spudctl-dl-verify-")?;
    let verified = verify_and_extract(&assets, &signers, tmp.path())?;

    if !out_dir.exists() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(out_dir)?;
    }
    spud_store::fs::write_private_file_atomic(&out_dir.join("SHA256SUMS"), &assets.sums_bytes)?;
    spud_store::fs::write_private_file_atomic(&out_dir.join("SHA256SUMS.sig"), &assets.sig_bytes)?;
    spud_store::fs::write_private_file_atomic(&out_dir.join(&assets.manifest_name), &assets.manifest_bytes)?;
    spud_store::fs::write_private_file_atomic(&out_dir.join(&assets.tarball_name), &assets.tarball_bytes)?;

    Ok(Value::Object(map_of([
        ("status", Value::from("downloaded_and_verified")),
        ("execution", Value::from("staged")),
        ("version", Value::from(verified.manifest.version)),
        ("commit", Value::from(verified.manifest.commit)),
        ("target", Value::from(target)),
        ("signing_key_fingerprint", Value::from(verified.signature.fingerprint)),
        ("binaries_verified", Value::from(verified.extracted.binaries.len())),
        ("out_dir", Value::from(out_dir.to_string_lossy().as_ref())),
    ])))
}

fn cmd_apply(args: &[String]) -> Result<Value> {
    let flags = parse_flags(args)?;
    let cfg = load_cfg_or_default(flags.config.as_deref())?;
    let current = match &flags.current {
        Some(v) => SemVer::parse(v)?,
        None => SemVer::parse(env!("CARGO_PKG_VERSION"))?,
    };
    let target_version = match &flags.version {
        Some(v) => Some(SemVer::parse(v)?),
        None => None,
    };
    let target_triple = match &flags.target {
        Some(t) => validate_target_triple(t)?,
        None => host_target_triple(),
    };
    let signers = load_signers(flags.allowed_signers.as_deref(), cfg.allowed_signers.as_deref())?;
    if flags.plan {
        return Ok(Value::Object(map_of([
            ("status", Value::from("planned")),
            ("action", Value::from("apply")),
            ("execution", Value::from("none")),
            ("current_version", Value::from(current.tag())),
            ("profile", Value::from(cfg.profile.as_str())),
            ("target", Value::from(target_triple)),
        ])));
    }
    let source = make_source(&flags, &cfg)?;
    let mut ops = SystemdOps;
    apply_update(
        &cfg,
        &source,
        &mut ops,
        &ApplyOptions {
            current_version: &current,
            target_version: target_version.as_ref(),
            target_triple,
            signers: &signers,
            auto_mode: flags.auto_mode,
            allow_downgrade: flags.allow_downgrade,
            include_gateway: flags.include_gateway,
            apply: flags.apply,
            now_unix: now_unix_secs(),
        },
    )
}

fn cmd_status(args: &[String]) -> Result<Value> {
    let flags = parse_flags(args)?;
    let path = match flags.status_file {
        Some(p) => p,
        None => load_cfg_or_default(flags.config.as_deref())?.status_file,
    };
    ensure(path.is_absolute(), "absolute_path_required")?;
    let bytes = spud_store::fs::read_private_file_bounded(&path, 64 * 1024, spud_store::fs::ModeRule::OwnerOnly)?;
    let status: UpdateStatus = serde_json::from_slice(&bytes).map_err(|_| rej("update_status_invalid"))?;
    ensure(status.schema == UPDATE_STATUS_SCHEMA, "update_status_schema")?;
    Ok(spud_proto::to_value(&status)?)
}

fn cmd_render_units(args: &[String]) -> Result<Value> {
    let flags = parse_flags(args)?;
    let cfg_path = flags.config.unwrap_or_else(|| PathBuf::from("/etc/spudguard/update.toml"));
    ensure(cfg_path.is_absolute(), "absolute_path_required")?;
    let cfg_s = cfg_path.to_string_lossy();
    let example_toml = format!(
        "# SpudGuard signed release updates (auto_update is OFF by default)\n\
[updates]\n\
auto_update = false\n\
channel = \"stable\"\n\
allow_major = false\n\
profile = \"manager\"\n\
repo = \"{}\"\n\
bin_dir = \"/usr/local/libexec/spudguard\"\n\
libexec_dir = \"/usr/local/libexec/spudguard\"\n\
staging_dir = \"/var/lib/spudguard-shadow/updates\"\n\
status_file = \"/var/lib/spudguard-shadow-reports/update-status.json\"\n\
site_config = \"/etc/spudguard-shadow/site.toml\"\n\
manager_state = \"/var/lib/spudguard-shadow/shadow-manager-1\"\n\
maintenance_window_utc = \"03:00-05:00\"\n\
health_timeout_seconds = 60\n\
rehearse_before_apply = true\n\
preserve_gateway = true\n",
        fetch::DEFAULT_GITHUB_REPO
    );
    let check_service = format!(
        "[Unit]\nDescription=SpudGuard: check for signed updates (read-only)\nAfter=network-online.target\nWants=network-online.target\nConditionPathExists={cfg_s}\n\n\
[Service]\nType=oneshot\nUser=spudguard-shadow\nGroup=spudguard-shadow\nExecStart=/usr/local/libexec/spudguard/spudctl update check --config {cfg_s} --status-file /var/lib/spudguard-shadow-reports/update-status.json\n\
StateDirectory=spudguard-shadow-reports\nStateDirectoryMode=0700\nUMask=0077\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nReadWritePaths=/var/lib/spudguard-shadow-reports\n"
    );
    let check_timer = "[Unit]\nDescription=Check daily for signed SpudGuard releases (opt-in, read-only)\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1800\nPersistent=true\nUnit=spudguard-update-check.service\n\n[Install]\nWantedBy=timers.target\n";
    let auto_service = format!(
        "[Unit]\nDescription=SpudGuard: opt-in signed auto-update (disabled unless auto_update = true)\nAfter=network-online.target\nWants=network-online.target\nConditionPathExists={cfg_s}\n\n\
[Service]\nType=oneshot\nExecStart=/usr/local/libexec/spudguard/spudctl update apply --config {cfg_s} --auto --apply\n\
UMask=0077\nPrivateTmp=yes\nProtectHome=yes\n"
    );
    let auto_timer = "[Unit]\nDescription=Opt-in signed SpudGuard auto-update timer (disabled by default)\n\n[Timer]\nOnCalendar=*-*-* 03:30:00 UTC\nRandomizedDelaySec=900\nPersistent=false\nUnit=spudguard-auto-update.service\n\n[Install]\nWantedBy=timers.target\n";

    Ok(Value::Object(map_of([
        ("status", Value::from("rendered")),
        ("execution", Value::from("none")),
        ("signing_key_fingerprint", Value::from(PINNED_RELEASE_KEY_FINGERPRINT)),
        ("update_example_toml", Value::from(example_toml)),
        ("spudguard_update_check_service", Value::from(check_service)),
        ("spudguard_update_check_timer", Value::from(check_timer)),
        ("spudguard_auto_update_service", Value::from(auto_service)),
        ("spudguard_auto_update_timer", Value::from(auto_timer)),
    ])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::main_result;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::os::unix::fs::PermissionsExt;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn help_and_render_units_work_offline() {
        let (code, out) = main_result(&args(&["update", "--help"]));
        assert_eq!(code, 0);
        assert!(out.starts_with("Rule: a command that changes something prints its plan"));
        assert!(out.contains("spudctl update check"));

        let (code, out) = main_result(&args(&["update", "render-units"]));
        assert_eq!(code, 0);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["status"], "rendered");
        assert_eq!(v["signing_key_fingerprint"], PINNED_RELEASE_KEY_FINGERPRINT);
        assert!(v["update_example_toml"].as_str().unwrap().contains("auto_update = false"));
        assert!(v["spudguard_auto_update_service"].as_str().unwrap().contains("--auto --apply"));
    }

    #[test]
    fn verify_check_download_status_and_plan_work_end_to_end_offline() {
        let tmp = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let rel_dir = tmp.path().join("release");
        fs::DirBuilder::new().mode(0o700).create(&rel_dir).unwrap();
        let signer = apply::tests::make_signed_release_dir(&rel_dir, "v1.0.3", b"SYNTHETIC-SPUDD");

        let signers_file = tmp.path().join("allowed_signers");
        let signer_line = format!(
            "{} namespaces=\"{}\" ssh-ed25519 {}\n",
            signer.principal,
            signer.namespace,
            STANDARD.encode(signer.public_key.to_blob())
        );
        fs::write(&signers_file, signer_line.as_bytes()).unwrap();
        let status_file = tmp.path().join("update-status.json");
        let dl_dir = tmp.path().join("downloaded");

        let rel_s = rel_dir.to_string_lossy().into_owned();
        let sig_s = signers_file.to_string_lossy().into_owned();
        let status_s = status_file.to_string_lossy().into_owned();
        let dl_s = dl_dir.to_string_lossy().into_owned();

        // 1. update verify
        let (code, out) = main_result(&args(&[
            "update",
            "verify",
            "--source-dir",
            &rel_s,
            "--version",
            "v1.0.3",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--allowed-signers",
            &sig_s,
        ]));
        assert_eq!(code, 0, "{out}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["status"], "verified");
        assert_eq!(v["signing_key_fingerprint"], signer.fingerprint);
        assert_eq!(v["binaries_verified"], 1);

        // 2. update check writes status snapshot (0600) and update status reads it back
        let (code, out) = main_result(&args(&[
            "update",
            "check",
            "--source-dir",
            &rel_s,
            "--current",
            "1.0.2",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--allowed-signers",
            &sig_s,
            "--status-file",
            &status_s,
        ]));
        assert_eq!(code, 0, "{out}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["status"], "update_available");
        assert_eq!(v["update_available"], true);
        assert_eq!(v["latest_version"], "v1.0.3");

        let (code, out) = main_result(&args(&["update", "status", "--status-file", &status_s]));
        assert_eq!(code, 0, "{out}");
        let st: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(st["schema"], UPDATE_STATUS_SCHEMA);
        assert_eq!(st["authority"], "none");
        assert_eq!(st["current_version"], "v1.0.2");
        assert_eq!(st["latest_version"], "v1.0.3");

        // 2b. update check preserves prior last_applied_version / last_applied_at history
        let mut prior: UpdateStatus = serde_json::from_value(st).unwrap();
        prior.last_applied_version = Some("v1.0.2".to_owned());
        prior.last_applied_at = Some(1_700_000_123);
        write_status_snapshot(&status_file, &prior).unwrap();
        let (code, out) = main_result(&args(&[
            "update",
            "check",
            "--source-dir",
            &rel_s,
            "--current",
            "1.0.2",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--allowed-signers",
            &sig_s,
            "--status-file",
            &status_s,
        ]));
        assert_eq!(code, 0, "{out}");
        let (code, out) = main_result(&args(&["update", "status", "--status-file", &status_s]));
        assert_eq!(code, 0, "{out}");
        let st2: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(st2["last_applied_version"], "v1.0.2");
        assert_eq!(st2["last_applied_at"], 1_700_000_123);

        // 3. update download verifies before saving to --out
        let (code, out) = main_result(&args(&[
            "update",
            "download",
            "--source-dir",
            &rel_s,
            "--version",
            "v1.0.3",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--allowed-signers",
            &sig_s,
            "--out",
            &dl_s,
        ]));
        assert_eq!(code, 0, "{out}");
        let dl: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(dl["status"], "downloaded_and_verified");
        assert!(dl_dir.join("SHA256SUMS.sig").exists());

        // 4. update apply without --apply prints dry-run plan and makes no changes
        let (code, out) = main_result(&args(&[
            "update",
            "apply",
            "--source-dir",
            &rel_s,
            "--current",
            "1.0.2",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--allowed-signers",
            &sig_s,
        ]));
        assert_eq!(code, 0, "{out}");
        let plan: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(plan["status"], "planned");
        assert_eq!(plan["execution"], "none");
    }
}
