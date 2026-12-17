//! First-class forced-command SSH helper (`spudd repair-door`, Wave 45A).
//!
//! Runs on a managed Linux host (or gateway) behind an `authorized_keys` forced command:
//!
//! ```text
//! command="/usr/local/libexec/spudguard/spudd repair-door --vault /var/lib/spudguard-repair-vault"
//! ```
//!
//! (with `--allow-nft` added only on hosts or gateways that explicitly opt in to `nftables`
//! isolation).
//!
//! Security properties:
//! - **Zero shell**: `SSH_ORIGINAL_COMMAND` is validated against a closed ASCII character check
//!   (<= 1024 bytes, no control characters, no non-space whitespace, no quotes or shell
//!   metacharacters) and split strictly on ASCII spaces without expansion. Subprocesses (`nft`,
//!   read-only inspection tools) are spawned directly by absolute path with cleared environments,
//!   bounded timeouts, and capped output.
//! - **Confined Line 3 (`line3`)**: `spudguard-network-host line3 <lease_id> <verb> [target]`
//!   validates the lease slug, parses [`RepairToolVerb`], validates the tool call with
//!   [`QuarantineToolCall::validate`], binds a [`LocalConfinedExecutor`] rooted at `--root` with
//!   the owner-only (`0700`, symlink-free) `--vault`, and writes one canonical `HelperAnswer`
//!   JSON line to stdout.
//! - **Opt-in verified `nftables` (`nft`)**: `spudguard-network-host nft <quarantine|release|status>`
//!   is refused (`nft_mode_disabled`) unless `--allow-nft` is passed. With `--allow-nft`, it reads
//!   at most 64 KiB of `spudguard.network-host-ssh.v1` JSON from stdin, validates every structured
//!   target field through [`QuarantineTarget::validate`], re-generates the canonical `nft -f -`
//!   script server-side via [`build_nft_quarantine_script`] / [`build_nft_release_script`] (never
//!   trusting or executing an unverified `script` string from stdin, and refusing any mismatch),
//!   applies the server-generated script directly to `--nft-program -f -`, and empirically reads
//!   back `nft list set inet spud_quarantine <set>` before reporting `confirmed: true`.
//! - **Fail closed**: every refusal emits one canonical JSON object with `"ok": false` on stdout
//!   and exits with code `2` (`0` only when `"ok": true`).

use super::drivers::{DEFAULT_NFT_PROGRAM, SSH_HELPER_COMMAND, SSH_HELPER_SCHEMA, lists_address};
use super::repair_runner::{LocalConfinedExecutor, LocalPrograms, is_lease_slug, undo_id_of_lease};
use serde::{Deserialize, Serialize};
use spud_ai::quarantine_repair::{ConfinedToolExecutor, QuarantineToolCall, RepairToolVerb};
use spud_execd::quarantine_host::{
    DriverAction, MAX_PROTECTED_IPS, NFT_QUARANTINE_TABLE, NFT_SET_V4, NFT_SET_V6, NftPlacement, QuarantineTarget,
    build_nft_quarantine_script, build_nft_release_script,
};
use spud_proto::{Map, Value, canonical};
use spud_store::StoreError;
use spud_store::fs::{current_uid, ensure_private_dir, perm_bits};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

/// Maximum `SSH_ORIGINAL_COMMAND` length accepted, in bytes.
pub const MAX_COMMAND_BYTES: usize = 1024;
/// Maximum `nft` JSON payload read from standard input, in bytes (64 KiB).
pub const MAX_NFT_STDIN_BYTES: usize = 64 * 1024;
/// Maximum `nft` subprocess standard output captured, in bytes (64 KiB).
const MAX_NFT_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum `provider_ref` length accepted, in characters.
const MAX_PROVIDER_REF_CHARS: usize = 2048;
/// Default `nft` subprocess timeout, in seconds.
const DEFAULT_NFT_TIMEOUT_SECS: u64 = 15;

/// CLI / invocation configuration for `spudd repair-door`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairDoorConfig {
    /// Owner-only (`0700`) directory for exact-undo snapshots (absolute, no symlinks, no `..`).
    pub vault: PathBuf,
    /// Root filesystem passed to [`LocalConfinedExecutor`] (`/` on live hosts).
    pub root: PathBuf,
    /// Must be `true` to allow `spudguard-network-host nft ...` commands.
    pub allow_nft: bool,
    /// Absolute path to `nft` (default `/usr/sbin/nft`, no `..`).
    pub nft_program: PathBuf,
    /// Optional command override (defaults to `SSH_ORIGINAL_COMMAND` when `None`).
    pub command: Option<String>,
}

impl RepairDoorConfig {
    /// Default configuration for `vault`, rooted at `/`, with `--allow-nft` off.
    pub fn new(vault: PathBuf) -> Self {
        RepairDoorConfig {
            vault,
            root: PathBuf::from("/"),
            allow_nft: false,
            nft_program: PathBuf::from(DEFAULT_NFT_PROGRAM),
            command: None,
        }
    }
}

/// Result of one `repair-door` invocation: whether it succeeded (`0` vs `2`) and its single
/// canonical JSON line (without trailing newline).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairDoorOutcome {
    /// `true` -> exit `0`; `false` -> exit `2`.
    pub ok: bool,
    /// Canonical single-line JSON object written to standard output.
    pub json: String,
}

/// Structured `spudguard.network-host-ssh.v1` request sent over stdin for `nft` operations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NftSshRequest {
    /// Must equal [`SSH_HELPER_SCHEMA`] (`"spudguard.network-host-ssh.v1"`).
    pub schema: String,
    /// Must equal `"linux_nftables"`.
    pub kind: String,
    /// Must match the command's action word (`"quarantine"`, `"release"`, or `"status"`).
    pub action: String,
    /// `"gateway_forward"` or `"host_local"`.
    pub placement: String,
    /// Quarantine lease identifier (`[a-z0-9][a-z0-9_-]{3,63}`).
    pub lease_id: String,
    /// Canonical lowercase RFC 1123 host identifier.
    pub host_id: String,
    /// Canonical IP address to isolate, release, or query.
    pub target_ip: String,
    /// Lease timeout in seconds (`60..=3600`).
    #[serde(alias = "lease_seconds")]
    pub lease_secs: u32,
    /// Manager IP address kept reachable through the management escape hatch.
    pub manager_ip: String,
    /// Manager TCP ports kept reachable (`1..=8` distinct non-zero ports).
    pub manager_allowed_ports: Vec<u16>,
    /// Protected infrastructure IP addresses that must never be isolated.
    #[serde(default)]
    pub protected_ips: Vec<String>,
    /// Reason slug (`[a-z0-9][a-z0-9_-]{2,63}`).
    pub reason_code: String,
    /// Optional client-rendered `nft -f -` script; when present, must match the server-generated
    /// script byte-for-byte (and must be absent on `status`).
    #[serde(default)]
    pub script: Option<String>,
    /// Optional opaque provider reference echoed back when valid.
    #[serde(default)]
    pub provider_ref: Option<String>,
}

fn opt_str_val(value: Option<&str>) -> Value {
    match value {
        Some(s) => Value::from(s),
        None => Value::Null,
    }
}

fn helper_answer_outcome(ok: bool, code: &str, output: &str, undo_snapshot_id: Option<&str>) -> RepairDoorOutcome {
    let mut map = Map::new();
    map.insert("code".to_owned(), Value::from(code));
    map.insert("ok".to_owned(), Value::from(ok));
    map.insert("output".to_owned(), Value::from(output));
    map.insert("undo_snapshot_id".to_owned(), opt_str_val(undo_snapshot_id));
    RepairDoorOutcome { ok, json: canonical::to_string(&Value::Object(map)) }
}

fn line3_refuse(code: &str) -> RepairDoorOutcome {
    helper_answer_outcome(false, code, "", None)
}

#[allow(clippy::too_many_arguments)]
fn nft_outcome(
    ok: bool,
    code: &str,
    action: Option<&str>,
    status: &str,
    confirmed: bool,
    applied: bool,
    quarantined: Option<bool>,
    released: Option<bool>,
    lease_id: Option<&str>,
    target_ip: Option<&str>,
    provider_ref: Option<&str>,
    detail: &str,
) -> RepairDoorOutcome {
    let mut map = Map::new();
    map.insert("action".to_owned(), opt_str_val(action));
    map.insert("applied".to_owned(), Value::from(applied));
    map.insert("code".to_owned(), Value::from(code));
    map.insert("confirmed".to_owned(), Value::from(confirmed));
    map.insert("detail".to_owned(), Value::from(detail));
    map.insert("lease_id".to_owned(), opt_str_val(lease_id));
    map.insert("ok".to_owned(), Value::from(ok));
    map.insert("provider_ref".to_owned(), opt_str_val(provider_ref));
    map.insert(
        "quarantined".to_owned(),
        match quarantined {
            Some(q) => Value::from(q),
            None => Value::Null,
        },
    );
    if let Some(r) = released {
        map.insert("released".to_owned(), Value::from(r));
    }
    map.insert("schema".to_owned(), Value::from(SSH_HELPER_SCHEMA));
    map.insert("status".to_owned(), Value::from(status));
    map.insert("target_ip".to_owned(), opt_str_val(target_ip));
    RepairDoorOutcome { ok, json: canonical::to_string(&Value::Object(map)) }
}

fn nft_refuse(
    code: &str,
    action: Option<&str>,
    lease_id: Option<&str>,
    target_ip: Option<&str>,
    detail: &str,
) -> RepairDoorOutcome {
    nft_outcome(false, code, action, "refused", false, false, None, None, lease_id, target_ip, None, detail)
}

/// Check that `path` is UTF-8, absolute, free of control characters, `.`, `..`, repeated slashes,
/// and (when `require_normal` is `true`) names a path below `/`.
fn check_clean_abs_path(path: &Path, require_normal: bool) -> Result<(), &'static str> {
    let Some(text) = path.to_str() else {
        return Err("path_not_utf8");
    };
    if text.is_empty() || !text.starts_with('/') || !path.is_absolute() || text.chars().any(char::is_control) {
        return Err("path_not_absolute");
    }
    if text == "/" {
        return if require_normal { Err("path_invalid") } else { Ok(()) };
    }
    if text.ends_with('/') {
        return Err("path_invalid");
    }
    for seg in text.split('/').skip(1) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("path_traversal");
        }
    }
    let mut saw_root = false;
    let mut normal_count = 0usize;
    for comp in path.components() {
        match comp {
            Component::RootDir => saw_root = true,
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return Err("path_invalid");
                }
                normal_count = normal_count.saturating_add(1);
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err("path_traversal");
            }
        }
    }
    if !saw_root || (require_normal && normal_count == 0) {
        return Err("path_invalid");
    }
    Ok(())
}

/// Validate `--vault`: clean absolute non-root path, zero symlinks on any ancestor or the vault
/// itself, created `0700` if missing, owned by the current user with exact mode `0700`.
fn validate_vault_dir(vault: &Path) -> Result<(), &'static str> {
    if check_clean_abs_path(vault, true).is_err() {
        return Err("vault_path_invalid");
    }
    let mut cur = PathBuf::new();
    for comp in vault.components() {
        match comp {
            Component::RootDir => cur.push("/"),
            Component::Normal(seg) => cur.push(seg),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return Err("vault_path_invalid"),
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err("vault_symlink");
                }
                if !meta.is_dir() {
                    return Err("vault_not_directory");
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(_) => return Err("vault_unreadable"),
        }
    }
    let meta = ensure_private_dir(vault).map_err(|e| match e {
        StoreError::Symlink => "vault_symlink",
        StoreError::ParentDirectory | StoreError::BadMode | StoreError::WrongOwner => "vault_not_private",
        _ => "vault_unwritable",
    })?;
    if meta.file_type().is_symlink() {
        return Err("vault_symlink");
    }
    if !meta.is_dir() || meta.uid() != current_uid() || perm_bits(&meta) != 0o700 {
        return Err("vault_not_private");
    }
    let mut verify = PathBuf::new();
    for comp in vault.components() {
        match comp {
            Component::RootDir => verify.push("/"),
            Component::Normal(seg) => verify.push(seg),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return Err("vault_path_invalid"),
        }
        let m = fs::symlink_metadata(&verify).map_err(|_| "vault_unreadable")?;
        if m.file_type().is_symlink() {
            return Err("vault_symlink");
        }
        if !m.is_dir() {
            return Err("vault_not_directory");
        }
    }
    Ok(())
}

/// Validate `--root`: clean absolute directory with zero symlinks on any component.
fn validate_root_dir(root: &Path) -> Result<(), &'static str> {
    if check_clean_abs_path(root, false).is_err() {
        return Err("root_path_invalid");
    }
    let mut cur = PathBuf::new();
    for comp in root.components() {
        match comp {
            Component::RootDir => cur.push("/"),
            Component::Normal(seg) => cur.push(seg),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return Err("root_path_invalid"),
        }
        let meta = fs::symlink_metadata(&cur).map_err(|_| "root_missing")?;
        if meta.file_type().is_symlink() {
            return Err("root_symlink");
        }
        if !meta.is_dir() {
            return Err("root_not_directory");
        }
    }
    Ok(())
}

/// Validate `--nft-program`: clean absolute path below `/` with no `..`, `.`, or `//`. When
/// `--allow-nft` is enabled, also require the target binary itself to exist as a non-symlink,
/// non-world-writable regular file (ancestor symlinks such as `/usr/sbin -> bin` on usrmerge
/// distros remain permitted).
fn validate_nft_program(nft_program: &Path, allow_nft: bool) -> Result<(), &'static str> {
    check_clean_abs_path(nft_program, true).map_err(|_| "nft_program_invalid")?;
    if allow_nft {
        let meta = fs::symlink_metadata(nft_program).map_err(|_| "nft_program_missing")?;
        if meta.file_type().is_symlink() {
            return Err("nft_program_symlink");
        }
        if !meta.is_file() {
            return Err("nft_program_not_file");
        }
        if perm_bits(&meta) & 0o002 != 0 {
            return Err("nft_program_world_writable");
        }
    }
    Ok(())
}

fn is_forbidden_shell_meta(c: char) -> bool {
    matches!(
        c,
        ';' | '|'
            | '&'
            | '$'
            | '`'
            | '<'
            | '>'
            | '('
            | ')'
            | '\\'
            | '\''
            | '"'
            | '*'
            | '?'
            | '{'
            | '}'
            | '!'
            | '['
            | ']'
            | '~'
            | '#'
    )
}

/// Strict validation and space-only tokenization of `SSH_ORIGINAL_COMMAND`.
fn parse_original_command(raw: &str) -> Result<Vec<&str>, &'static str> {
    if raw.is_empty() {
        return Err("empty_command");
    }
    if raw.len() > MAX_COMMAND_BYTES {
        return Err("command_too_long");
    }
    if !raw.is_ascii() {
        return Err("command_non_ascii");
    }
    for ch in raw.chars() {
        if ch.is_control() || (ch.is_whitespace() && ch != ' ') {
            return Err("command_control_char");
        }
        if is_forbidden_shell_meta(ch) {
            return Err("command_shell_metacharacter");
        }
    }
    let tokens: Vec<&str> = raw.split_ascii_whitespace().collect();
    if tokens.is_empty() {
        return Err("empty_command");
    }
    Ok(tokens)
}

/// Run `program` with discrete `args` (never a shell), optional `stdin_bytes`, cleared environment,
/// bounded output, and a hard timeout.
fn run_bounded_with_stdin(
    program: &Path,
    args: &[String],
    stdin_bytes: &[u8],
    timeout: Duration,
) -> Result<(bool, Vec<u8>), &'static str> {
    let stdin_cfg = if stdin_bytes.is_empty() { Stdio::null() } else { Stdio::piped() };
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(stdin_cfg)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "program_spawn_failed")?;

    let writer = if stdin_bytes.is_empty() {
        None
    } else {
        let pipe = child.stdin.take();
        let payload = stdin_bytes.to_vec();
        Some(std::thread::spawn(move || {
            let Some(mut input) = pipe else { return false };
            input.write_all(&payload).is_ok() && input.flush().is_ok()
        }))
    };

    let stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(s) = stdout {
            let cap = u64::try_from(MAX_NFT_OUTPUT_BYTES).unwrap_or(u64::MAX).saturating_add(1);
            let _ = s.take(cap).read_to_end(&mut out);
        }
        out
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(w) = writer {
                    let _ = w.join();
                }
                let _ = reader.join();
                return Err("program_wait_failed");
            }
        }
    };

    let stdin_ok = match writer {
        Some(w) => w.join().unwrap_or(false),
        None => true,
    };
    let out = reader.join().unwrap_or_default();
    if out.len() > MAX_NFT_OUTPUT_BYTES {
        return Err("program_output_too_large");
    }
    match status {
        Some(st) => Ok((st.success() && stdin_ok, out)),
        None => Err("program_timeout"),
    }
}

/// Empirically check whether `ip` is in `inet spud_quarantine <quarantined_v4|quarantined_v6>`.
///
/// When `allow_absent_table` is `true` (`status` before any quarantine table has ever been
/// created), a failed `list set` falls back to `nft list tables` and returns `Ok(false)` only if
/// `list tables` succeeds and confirms `spud_quarantine` is absent.
fn nft_empirically_lists_ip(
    nft_program: &Path,
    ip: IpAddr,
    allow_absent_table: bool,
    timeout: Duration,
) -> Result<bool, &'static str> {
    let ip = ip.to_canonical();
    let set = if ip.is_ipv4() { NFT_SET_V4 } else { NFT_SET_V6 };
    let list_set: Vec<String> =
        ["list", "set", "inet", NFT_QUARANTINE_TABLE, set].iter().map(|s| (*s).to_owned()).collect();
    match run_bounded_with_stdin(nft_program, &list_set, b"", timeout)? {
        (true, out) => Ok(lists_address(&out, ip)),
        (false, _) if allow_absent_table => {
            let list_tables = vec!["list".to_owned(), "tables".to_owned()];
            match run_bounded_with_stdin(nft_program, &list_tables, b"", timeout)? {
                (true, out) if !String::from_utf8_lossy(&out).split_whitespace().any(|w| w == NFT_QUARANTINE_TABLE) => {
                    Ok(false)
                }
                _ => Err("nft_status_failed"),
            }
        }
        (false, _) => Err("nft_list_failed"),
    }
}

fn line3_target_fenced(config: &RepairDoorConfig, verb: RepairToolVerb, target: Option<&str>) -> bool {
    if !matches!(
        verb,
        RepairToolVerb::CheckFileSha256
            | RepairToolVerb::InspectRecentFileChanges
            | RepairToolVerb::QuarantineFileWithBackup
    ) {
        return false;
    }
    let Some(t) = target else { return false };
    let path = Path::new(t);
    if !path.is_absolute() {
        return false;
    }
    let mut resolved = config.root.clone();
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            resolved.push(seg);
        }
    }
    if resolved == config.vault || resolved.starts_with(&config.vault) {
        return true;
    }
    if resolved == config.nft_program {
        return true;
    }
    if let (Ok(r_can), Ok(n_can)) = (fs::canonicalize(&resolved), fs::canonicalize(&config.nft_program))
        && r_can == n_can
    {
        return true;
    }
    false
}

fn handle_line3(config: &RepairDoorConfig, tokens: &[&str]) -> RepairDoorOutcome {
    if tokens.len() != 4 && tokens.len() != 5 {
        return line3_refuse("invalid_line3_arguments");
    }
    let Some(&lease_id) = tokens.get(2) else {
        return line3_refuse("invalid_line3_arguments");
    };
    if !is_lease_slug(lease_id) {
        return line3_refuse("lease_id_invalid");
    }
    let Some(&verb_word) = tokens.get(3) else {
        return line3_refuse("invalid_line3_arguments");
    };
    let Ok(verb) = RepairToolVerb::parse(verb_word) else {
        return line3_refuse("unknown_verb");
    };
    let target = tokens.get(4).copied();
    if let Some(t) = target
        && (t.is_empty() || t.starts_with('-') || t.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return line3_refuse("invalid_target");
    }
    if verb == RepairToolVerb::ExactUndoRepair
        && let Some(t) = target
        && !undo_id_of_lease(t, lease_id)
    {
        return line3_refuse("undo_snapshot_other_lease");
    }
    if line3_target_fenced(config, verb, target) {
        return line3_refuse("refused_protected_target");
    }
    let call = QuarantineToolCall::new(verb, target, "Forced-command repair door execution.");
    if let Err(code) = call.validate(true, &RepairToolVerb::ALL) {
        return line3_refuse(code);
    }
    let programs = LocalPrograms { nft: config.nft_program.clone(), ..LocalPrograms::default() };
    let executor = match LocalConfinedExecutor::for_next_lease(config.root.clone(), config.vault.clone()) {
        Ok(exec) => exec.with_programs(programs),
        Err(_) => return line3_refuse("executor_init_failed"),
    };
    if let Err(code) = executor.bind_lease(lease_id) {
        return line3_refuse(code);
    }
    let res = executor.execute(&call);
    helper_answer_outcome(res.ok, &res.code, &res.output, res.undo_snapshot_id.as_deref())
}

fn read_bounded_stdin(stdin: &mut dyn Read) -> Result<Vec<u8>, &'static str> {
    let mut buf = Vec::new();
    let cap = u64::try_from(MAX_NFT_STDIN_BYTES).unwrap_or(u64::MAX).saturating_add(1);
    stdin.take(cap).read_to_end(&mut buf).map_err(|_| "stdin_read_failed")?;
    if buf.len() > MAX_NFT_STDIN_BYTES {
        return Err("stdin_too_large");
    }
    if buf.iter().all(u8::is_ascii_whitespace) {
        return Err("stdin_empty");
    }
    Ok(buf)
}

fn parse_nft_placement(raw: &str) -> Result<NftPlacement, &'static str> {
    match raw {
        "gateway_forward" => Ok(NftPlacement::GatewayForward),
        "host_local" => Ok(NftPlacement::HostLocal),
        _ => Err("nft_placement_invalid"),
    }
}

fn clean_provider_ref(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(text) = raw else { return Ok(None) };
    if text.is_empty() || text.chars().count() > MAX_PROVIDER_REF_CHARS || text.chars().any(char::is_control) {
        return Err("provider_ref_invalid");
    }
    Ok(Some(text.to_owned()))
}

fn handle_nft(config: &RepairDoorConfig, tokens: &[&str], stdin: &mut dyn Read) -> RepairDoorOutcome {
    if tokens.len() != 3 {
        return nft_refuse("invalid_nft_arguments", None, None, None, "expected exact 3 tokens");
    }
    let Some(&action_token) = tokens.get(2) else {
        return nft_refuse("invalid_nft_arguments", None, None, None, "missing nft action");
    };
    let action = match action_token {
        "quarantine" => DriverAction::Quarantine,
        "release" => DriverAction::Release,
        "status" => DriverAction::Status,
        _ => return nft_refuse("unknown_nft_action", None, None, None, "unsupported nft action"),
    };
    if !config.allow_nft {
        return nft_refuse(
            "nft_mode_disabled",
            Some(action_token),
            None,
            None,
            "nft mode is disabled without --allow-nft",
        );
    }

    let raw_stdin = match read_bounded_stdin(stdin) {
        Ok(bytes) => bytes,
        Err(code) => return nft_refuse(code, Some(action_token), None, None, "failed reading bounded nft stdin"),
    };
    let req: NftSshRequest = match serde_json::from_slice(&raw_stdin) {
        Ok(parsed) => parsed,
        Err(_) => {
            return nft_refuse(
                "stdin_invalid_json",
                Some(action_token),
                None,
                None,
                "invalid spudguard.network-host-ssh.v1 JSON",
            );
        }
    };

    if req.schema != SSH_HELPER_SCHEMA {
        return nft_refuse("invalid_schema", Some(action_token), None, None, "unexpected schema");
    }
    if req.kind != "linux_nftables" {
        return nft_refuse("invalid_kind", Some(action_token), None, None, "expected kind linux_nftables");
    }
    if req.action != action_token {
        return nft_refuse(
            "nft_action_mismatch",
            Some(action_token),
            None,
            None,
            "stdin action does not match SSH command action",
        );
    }
    let placement = match parse_nft_placement(&req.placement) {
        Ok(p) => p,
        Err(code) => return nft_refuse(code, Some(action_token), None, None, "invalid nft placement"),
    };
    let provider_ref = match clean_provider_ref(req.provider_ref.as_deref()) {
        Ok(r) => r,
        Err(code) => return nft_refuse(code, Some(action_token), None, None, "invalid provider_ref"),
    };
    let Ok(target_ip) = req.target_ip.parse::<IpAddr>().map(|ip| ip.to_canonical()) else {
        return nft_refuse("target_ip_invalid", Some(action_token), None, None, "invalid target_ip");
    };
    let Ok(manager_ip) = req.manager_ip.parse::<IpAddr>().map(|ip| ip.to_canonical()) else {
        return nft_refuse("manager_ip_invalid", Some(action_token), None, None, "invalid manager_ip");
    };
    if req.protected_ips.len() > MAX_PROTECTED_IPS {
        return nft_refuse("protected_ips_too_many", Some(action_token), None, None, "too many protected_ips");
    }
    let mut protected_ips = Vec::with_capacity(req.protected_ips.len());
    for raw_ip in &req.protected_ips {
        let Ok(parsed) = raw_ip.parse::<IpAddr>().map(|ip| ip.to_canonical()) else {
            return nft_refuse(
                "protected_ip_invalid",
                Some(action_token),
                None,
                None,
                "invalid entry in protected_ips",
            );
        };
        protected_ips.push(parsed);
    }

    let target = QuarantineTarget {
        lease_id: req.lease_id.clone(),
        host_id: req.host_id.clone(),
        target_ip: Some(target_ip),
        target_mac: None,
        proxmox_vmid: None,
        proxmox_node: None,
        lease_secs: req.lease_secs,
        manager_ip,
        manager_allowed_ports: req.manager_allowed_ports.clone(),
        protected_ips,
        protected_vmids: Vec::new(),
        reason_code: req.reason_code.clone(),
    };
    let target_ip_str = target_ip.to_string();
    if let Err(code) = target.validate() {
        return nft_refuse(code, Some(action_token), None, None, "quarantine target validation failed");
    }

    let timeout = Duration::from_secs(DEFAULT_NFT_TIMEOUT_SECS);
    match action {
        DriverAction::Status => {
            if req.script.is_some() {
                return nft_refuse(
                    "nft_script_unexpected",
                    Some(action_token),
                    Some(&target.lease_id),
                    Some(&target_ip_str),
                    "status must not carry a script",
                );
            }
            match nft_empirically_lists_ip(&config.nft_program, target_ip, true, timeout) {
                Ok(present) => {
                    let word = if present { "quarantined" } else { "released" };
                    nft_outcome(
                        true,
                        word,
                        Some("status"),
                        word,
                        true,
                        present,
                        Some(present),
                        None,
                        Some(&target.lease_id),
                        Some(&target_ip_str),
                        provider_ref.as_deref(),
                        &format!("nftables empirical set status: present={present}"),
                    )
                }
                Err(code) => nft_refuse(
                    code,
                    Some("status"),
                    Some(&target.lease_id),
                    Some(&target_ip_str),
                    "failed empirical nft status check",
                ),
            }
        }
        DriverAction::Quarantine => {
            let expected_script = match build_nft_quarantine_script(&target, placement) {
                Ok(script) => script,
                Err(code) => {
                    return nft_refuse(
                        code,
                        Some("quarantine"),
                        Some(&target.lease_id),
                        Some(&target_ip_str),
                        "failed building quarantine script",
                    );
                }
            };
            if let Some(sent_script) = &req.script
                && sent_script != &expected_script
            {
                return nft_refuse(
                    "nft_script_mismatch",
                    Some("quarantine"),
                    Some(&target.lease_id),
                    Some(&target_ip_str),
                    "stdin script does not match server-generated quarantine script",
                );
            }
            let apply_args = vec!["-f".to_owned(), "-".to_owned()];
            match run_bounded_with_stdin(&config.nft_program, &apply_args, expected_script.as_bytes(), timeout) {
                Ok((true, _)) => {}
                Ok((false, _)) => {
                    return nft_refuse(
                        "nft_apply_failed",
                        Some("quarantine"),
                        Some(&target.lease_id),
                        Some(&target_ip_str),
                        "nft -f - exited non-zero",
                    );
                }
                Err(code) => {
                    return nft_refuse(
                        code,
                        Some("quarantine"),
                        Some(&target.lease_id),
                        Some(&target_ip_str),
                        "nft -f - execution failed",
                    );
                }
            }
            let present = matches!(nft_empirically_lists_ip(&config.nft_program, target_ip, false, timeout), Ok(true));
            if present {
                nft_outcome(
                    true,
                    "quarantined",
                    Some("quarantine"),
                    "quarantined",
                    true,
                    true,
                    Some(true),
                    Some(false),
                    Some(&target.lease_id),
                    Some(&target_ip_str),
                    provider_ref.as_deref(),
                    "nftables quarantine applied and empirically verified in spud_quarantine",
                )
            } else {
                nft_outcome(
                    true,
                    "quarantine_unconfirmed",
                    Some("quarantine"),
                    "unconfirmed",
                    false,
                    false,
                    Some(false),
                    None,
                    Some(&target.lease_id),
                    Some(&target_ip_str),
                    provider_ref.as_deref(),
                    "nftables quarantine unconfirmed by empirical set readback",
                )
            }
        }
        DriverAction::Release => {
            let expected_script = match build_nft_release_script(&target) {
                Ok(script) => script,
                Err(code) => {
                    return nft_refuse(
                        code,
                        Some("release"),
                        Some(&target.lease_id),
                        Some(&target_ip_str),
                        "failed building release script",
                    );
                }
            };
            if let Some(sent_script) = &req.script
                && sent_script != &expected_script
            {
                return nft_refuse(
                    "nft_script_mismatch",
                    Some("release"),
                    Some(&target.lease_id),
                    Some(&target_ip_str),
                    "stdin script does not match server-generated release script",
                );
            }
            let apply_args = vec!["-f".to_owned(), "-".to_owned()];
            match run_bounded_with_stdin(&config.nft_program, &apply_args, expected_script.as_bytes(), timeout) {
                Ok((true, _)) => {}
                Ok((false, _)) => {
                    return nft_refuse(
                        "nft_apply_failed",
                        Some("release"),
                        Some(&target.lease_id),
                        Some(&target_ip_str),
                        "nft -f - exited non-zero",
                    );
                }
                Err(code) => {
                    return nft_refuse(
                        code,
                        Some("release"),
                        Some(&target.lease_id),
                        Some(&target_ip_str),
                        "nft -f - execution failed",
                    );
                }
            }
            let absent = matches!(nft_empirically_lists_ip(&config.nft_program, target_ip, false, timeout), Ok(false));
            if absent {
                nft_outcome(
                    true,
                    "released",
                    Some("release"),
                    "released",
                    true,
                    true,
                    Some(false),
                    Some(true),
                    Some(&target.lease_id),
                    Some(&target_ip_str),
                    provider_ref.as_deref(),
                    "nftables release applied and empirically verified absent from spud_quarantine",
                )
            } else {
                nft_outcome(
                    true,
                    "release_unconfirmed",
                    Some("release"),
                    "unconfirmed",
                    false,
                    false,
                    Some(true),
                    Some(false),
                    Some(&target.lease_id),
                    Some(&target_ip_str),
                    provider_ref.as_deref(),
                    "nftables release unconfirmed by empirical set readback",
                )
            }
        }
    }
}

fn probe_outcome(ok: bool, code: &str, allow_nft: bool) -> RepairDoorOutcome {
    let mut map = Map::new();
    map.insert("allow_nft".to_owned(), Value::from(allow_nft));
    map.insert("code".to_owned(), Value::from(code));
    map.insert("ok".to_owned(), Value::from(ok));
    map.insert("schema".to_owned(), Value::from(SSH_HELPER_SCHEMA));
    RepairDoorOutcome { ok, json: canonical::to_string(&Value::Object(map)) }
}

fn handle_probe(config: &RepairDoorConfig, tokens: &[&str]) -> RepairDoorOutcome {
    if tokens.len() != 2 {
        return line3_refuse("invalid_probe_arguments");
    }
    if config.allow_nft {
        let timeout = Duration::from_secs(DEFAULT_NFT_TIMEOUT_SECS);
        match run_bounded_with_stdin(&config.nft_program, &["--version".to_owned()], b"", timeout) {
            Ok((true, _)) => {}
            _ => return probe_outcome(false, "nft_probe_failed", config.allow_nft),
        }
    }
    probe_outcome(true, "ready", config.allow_nft)
}

/// Execute one `spudd repair-door` request in-process against `stdin`, always returning a single
/// canonical JSON object (`ok == true` -> exit `0`, `ok == false` -> exit `2`).
pub fn run_repair_door(config: &RepairDoorConfig, stdin: &mut dyn Read) -> RepairDoorOutcome {
    if let Err(code) = validate_vault_dir(&config.vault) {
        return line3_refuse(code);
    }
    if let Err(code) = validate_root_dir(&config.root) {
        return line3_refuse(code);
    }
    if let Err(code) = validate_nft_program(&config.nft_program, config.allow_nft) {
        return line3_refuse(code);
    }

    let raw_command = match &config.command {
        Some(cmd) => cmd.clone(),
        None => match std::env::var("SSH_ORIGINAL_COMMAND") {
            Ok(cmd) => cmd,
            Err(std::env::VarError::NotPresent) => return line3_refuse("missing_command"),
            Err(std::env::VarError::NotUnicode(_)) => return line3_refuse("command_invalid_encoding"),
        },
    };

    let tokens = match parse_original_command(&raw_command) {
        Ok(t) => t,
        Err(code) => return line3_refuse(code),
    };

    if tokens.first().copied() != Some(SSH_HELPER_COMMAND) {
        return line3_refuse("unsupported_command");
    }

    match tokens.get(1).copied() {
        Some("line3") => handle_line3(config, &tokens),
        Some("nft") => handle_nft(config, &tokens, stdin),
        Some("probe") => handle_probe(config, &tokens),
        _ => line3_refuse("unsupported_command"),
    }
}

/// CLI entrypoint for `spudd repair-door`: reads bounded stdin, writes one canonical JSON object
/// to stdout, and returns exit code `0` (`ok == true`) or `2` (`ok == false`).
pub fn run_cli(config: &RepairDoorConfig) -> ExitCode {
    let mut input = std::io::stdin().lock();
    let outcome = run_repair_door(config, &mut input);
    let mut output = std::io::stdout().lock();
    if writeln!(output, "{}", outcome.json).is_err() || output.flush().is_err() {
        return ExitCode::from(2);
    }
    if outcome.ok { ExitCode::SUCCESS } else { ExitCode::from(2) }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use spud_proto::digest::sha256_hex;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;

    const MANAGER_IP: &str = "198.51.100.10";
    const TARGET_IP: &str = "192.0.2.50";
    const LEASE_A: &str = "ql-1800000000-aabbccddeeff";
    const LEASE_B: &str = "ql-1800000000-112233445566";

    struct Harness {
        _tmp: tempfile::TempDir,
        base: PathBuf,
        root: PathBuf,
        vault: PathBuf,
    }

    fn harness() -> Harness {
        let tmp = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let base = tmp.path().to_path_buf();
        let root = base.join("root");
        let vault = base.join("vault");
        fs::create_dir_all(root.join("opt/evil")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        Harness { _tmp: tmp, base, root, vault }
    }

    fn base_config(h: &Harness, cmd: &str) -> RepairDoorConfig {
        RepairDoorConfig {
            vault: h.vault.clone(),
            root: h.root.clone(),
            allow_nft: false,
            nft_program: PathBuf::from(DEFAULT_NFT_PROGRAM),
            command: Some(cmd.to_owned()),
        }
    }

    fn parse_json(outcome: &RepairDoorOutcome) -> serde_json::Value {
        serde_json::from_str(&outcome.json).unwrap()
    }

    #[test]
    fn command_parser_rejects_empty_oversized_control_and_metacharacters() {
        let h = harness();
        let over = format!("spudguard-network-host line3 {LEASE_A} inspect_listening_ports {}", "a".repeat(1024));
        for (cmd, want_code) in [
            ("", "empty_command"),
            ("   ", "empty_command"),
            (over.as_str(), "command_too_long"),
            ("spudguard-network-host line3 ql-1234 inspect_listening_ports\nwhoami", "command_control_char"),
            ("spudguard-network-host line3 ql-1234 inspect_listening_ports\r", "command_control_char"),
            ("spudguard-network-host line3 ql-1234\tinspect_listening_ports", "command_control_char"),
            ("spudguard-network-host line3 ql-1234 inspect_listening_ports\0", "command_control_char"),
            ("spudguard-network-host line3 ql-1234 check_file_sha256 /opt/x;id", "command_shell_metacharacter"),
            ("spudguard-network-host line3 ql-1234 check_file_sha256 /opt/x|id", "command_shell_metacharacter"),
            ("spudguard-network-host line3 ql-1234 check_file_sha256 $(id)", "command_shell_metacharacter"),
            ("spudguard-network-host line3 ql-1234 check_file_sha256 `id`", "command_shell_metacharacter"),
            ("spudguard-network-host line3 ql-1234 check_file_sha256 '/opt/a'", "command_shell_metacharacter"),
            ("spudguard-network-host line3 ql-1234 check_file_sha256 \"/opt/a\"", "command_shell_metacharacter"),
            ("other-command line3 ql-1234 inspect_listening_ports", "unsupported_command"),
            ("spudguard-network-host", "unsupported_command"),
            ("spudguard-network-host shell", "unsupported_command"),
            ("spudguard-network-host proxmox status", "unsupported_command"),
        ] {
            let cfg = base_config(&h, cmd);
            let out = run_repair_door(&cfg, &mut Cursor::new(b""));
            assert!(!out.ok, "{cmd:?} should fail");
            let v = parse_json(&out);
            assert_eq!(v["ok"], false);
            assert_eq!(v["code"], want_code, "cmd={cmd:?}");
        }
    }

    #[test]
    fn vault_and_root_reject_traversal_symlinks_and_wide_permissions() {
        let h = harness();
        // Relative vault path.
        let mut cfg =
            base_config(&h, &format!("spudguard-network-host line3 {LEASE_A} inspect_recent_file_changes /opt"));
        cfg.vault = PathBuf::from("relative/vault");
        let out = run_repair_door(&cfg, &mut Cursor::new(b""));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "vault_path_invalid");

        // `..` in vault path.
        cfg.vault = h.base.join("a/../vault");
        let out = run_repair_door(&cfg, &mut Cursor::new(b""));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "vault_path_invalid");

        // Symlinked vault directory.
        let real_vault = h.base.join("real-vault");
        fs::create_dir_all(&real_vault).unwrap();
        fs::set_permissions(&real_vault, fs::Permissions::from_mode(0o700)).unwrap();
        let link_vault = h.base.join("link-vault");
        std::os::unix::fs::symlink(&real_vault, &link_vault).unwrap();
        cfg.vault = link_vault;
        let out = run_repair_door(&cfg, &mut Cursor::new(b""));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "vault_symlink");

        // World/group-readable vault directory (`0755`).
        let open_vault = h.base.join("open-vault");
        fs::create_dir_all(&open_vault).unwrap();
        fs::set_permissions(&open_vault, fs::Permissions::from_mode(0o755)).unwrap();
        cfg.vault = open_vault;
        let out = run_repair_door(&cfg, &mut Cursor::new(b""));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "vault_not_private");

        // Symlinked root directory.
        cfg.vault = h.vault.clone();
        let link_root = h.base.join("link-root");
        std::os::unix::fs::symlink(&h.root, &link_root).unwrap();
        cfg.root = link_root;
        let out = run_repair_door(&cfg, &mut Cursor::new(b""));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "root_symlink");

        // `--nft-program` with `..` is rejected.
        cfg.root = h.root.clone();
        cfg.nft_program = PathBuf::from("/usr/sbin/../bin/nft");
        let out = run_repair_door(&cfg, &mut Cursor::new(b""));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "nft_program_invalid");
    }

    #[test]
    fn line3_inspect_quarantine_exact_undo_and_cross_lease_refusals() {
        let h = harness();
        let dropper = h.root.join("opt/evil/dropper.sh");
        let payload = b"#!/bin/sh\necho synthetic-dropper 203.0.113.42\n";
        fs::write(&dropper, payload).unwrap();
        fs::set_permissions(&dropper, fs::Permissions::from_mode(0o750)).unwrap();
        let want_sha = sha256_hex(payload).as_str().to_owned();

        // 1. Read-only SHA-256 check.
        let out = run_repair_door(
            &base_config(&h, &format!("spudguard-network-host line3 {LEASE_A} check_file_sha256 /opt/evil/dropper.sh")),
            &mut Cursor::new(b""),
        );
        assert!(out.ok, "{}", out.json);
        let v = parse_json(&out);
        assert_eq!(v["code"], "file_hashed");
        assert!(v["output"].as_str().unwrap().contains(&want_sha));

        // 2. Read-only recent file changes.
        let out = run_repair_door(
            &base_config(&h, &format!("spudguard-network-host line3 {LEASE_A} inspect_recent_file_changes /opt/evil")),
            &mut Cursor::new(b""),
        );
        assert!(out.ok, "{}", out.json);
        let v = parse_json(&out);
        assert_eq!(v["code"], "recent_changes");
        assert!(v["output"].as_str().unwrap().contains("/opt/evil/dropper.sh"));

        // 3. Quarantine file with backup.
        let out = run_repair_door(
            &base_config(
                &h,
                &format!("spudguard-network-host line3 {LEASE_A} quarantine_file_with_backup /opt/evil/dropper.sh"),
            ),
            &mut Cursor::new(b""),
        );
        assert!(out.ok, "{}", out.json);
        let v = parse_json(&out);
        assert_eq!(v["code"], "file_quarantined");
        let undo_id = v["undo_snapshot_id"].as_str().unwrap().to_owned();
        assert_eq!(undo_id, format!("undo-{LEASE_A}-1"));
        assert!(!dropper.exists());

        // 4. Cross-lease undo is refused fail-closed without restoring the file.
        let cross = run_repair_door(
            &base_config(&h, &format!("spudguard-network-host line3 {LEASE_B} exact_undo_repair {undo_id}")),
            &mut Cursor::new(b""),
        );
        assert!(!cross.ok);
        assert_eq!(parse_json(&cross)["code"], "undo_snapshot_other_lease");
        assert!(!dropper.exists());

        // 5. Same-lease exact undo restores exact bytes, mode, and SHA-256.
        let restored = run_repair_door(
            &base_config(&h, &format!("spudguard-network-host line3 {LEASE_A} exact_undo_repair {undo_id}")),
            &mut Cursor::new(b""),
        );
        assert!(restored.ok, "{}", restored.json);
        assert_eq!(parse_json(&restored)["code"], "undo_restored");
        let got_bytes = fs::read(&dropper).unwrap();
        assert_eq!(got_bytes, payload);
        assert_eq!(sha256_hex(&got_bytes).as_str(), want_sha);
        assert_eq!(fs::metadata(&dropper).unwrap().permissions().mode() & 0o7777, 0o750);

        // 6. Unknown verb, extra token, and leading-dash target refusals.
        for (cmd, want) in [
            (format!("spudguard-network-host line3 {LEASE_A} run_arbitrary_shell /opt/evil"), "unknown_verb"),
            (
                format!("spudguard-network-host line3 {LEASE_A} check_file_sha256 /opt/a /opt/b"),
                "invalid_line3_arguments",
            ),
            (format!("spudguard-network-host line3 {LEASE_A}"), "invalid_line3_arguments"),
            ("spudguard-network-host line3 BAD_LEASE check_file_sha256 /opt/a".to_owned(), "lease_id_invalid"),
            (format!("spudguard-network-host line3 {LEASE_A} check_file_sha256 -rf"), "invalid_target"),
        ] {
            let r = run_repair_door(&base_config(&h, &cmd), &mut Cursor::new(b""));
            assert!(!r.ok, "{cmd}");
            assert_eq!(parse_json(&r)["code"], want, "{cmd}");
        }
    }

    fn sample_target() -> QuarantineTarget {
        QuarantineTarget {
            lease_id: LEASE_A.to_owned(),
            host_id: "web01.example.test".to_owned(),
            target_ip: Some(TARGET_IP.parse().unwrap()),
            target_mac: None,
            proxmox_vmid: None,
            proxmox_node: None,
            lease_secs: 1800,
            manager_ip: MANAGER_IP.parse().unwrap(),
            manager_allowed_ports: vec![8443],
            protected_ips: vec!["198.51.100.1".parse().unwrap()],
            protected_vmids: Vec::new(),
            reason_code: "c2_beacon".to_owned(),
        }
    }

    #[test]
    fn nft_mode_requires_allow_nft_and_rejects_tampered_scripts_and_bad_targets() {
        let h = harness();
        let target = sample_target();
        let q_script = build_nft_quarantine_script(&target, NftPlacement::GatewayForward).unwrap();
        let valid_body = serde_json::to_vec(&serde_json::json!({
            "schema": SSH_HELPER_SCHEMA,
            "kind": "linux_nftables",
            "action": "quarantine",
            "placement": "gateway_forward",
            "lease_id": target.lease_id,
            "host_id": target.host_id,
            "target_ip": TARGET_IP,
            "lease_secs": target.lease_secs,
            "manager_ip": MANAGER_IP,
            "manager_allowed_ports": [8443],
            "protected_ips": ["198.51.100.1"],
            "reason_code": target.reason_code,
            "script": q_script,
            "provider_ref": null,
        }))
        .unwrap();

        // 1. Refused when `--allow-nft` is false.
        let cfg_off = base_config(&h, "spudguard-network-host nft quarantine");
        let out = run_repair_door(&cfg_off, &mut Cursor::new(&valid_body));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "nft_mode_disabled");

        // 2. With `--allow-nft` on and a mock nft that fails if ever invoked, tampered scripts and
        //    invalid targets are rejected BEFORE `--nft-program` is spawned.
        let fail_if_called = h.base.join("nft-must-not-run");
        let marker = h.base.join("nft-ran-marker");
        fs::write(&fail_if_called, format!("#!/bin/sh\ntouch {}\nexit 0\n", marker.display())).unwrap();
        fs::set_permissions(&fail_if_called, fs::Permissions::from_mode(0o700)).unwrap();

        let mut cfg_on = base_config(&h, "spudguard-network-host nft quarantine");
        cfg_on.allow_nft = true;
        cfg_on.nft_program = fail_if_called;

        // Tampered script injection attempt.
        let tampered = serde_json::to_vec(&serde_json::json!({
            "schema": SSH_HELPER_SCHEMA,
            "kind": "linux_nftables",
            "action": "quarantine",
            "placement": "gateway_forward",
            "lease_id": target.lease_id,
            "host_id": target.host_id,
            "target_ip": TARGET_IP,
            "lease_secs": 1800,
            "manager_ip": MANAGER_IP,
            "manager_allowed_ports": [8443],
            "protected_ips": ["198.51.100.1"],
            "reason_code": "c2_beacon",
            "script": format!("{q_script}flush ruleset\n"),
        }))
        .unwrap();
        let out = run_repair_door(&cfg_on, &mut Cursor::new(&tampered));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "nft_script_mismatch");
        assert!(!marker.exists(), "nft must never execute when script is tampered");

        // Protected target IP attempt.
        let protected_body = serde_json::to_vec(&serde_json::json!({
            "schema": SSH_HELPER_SCHEMA,
            "kind": "linux_nftables",
            "action": "quarantine",
            "placement": "gateway_forward",
            "lease_id": target.lease_id,
            "host_id": target.host_id,
            "target_ip": "198.51.100.1",
            "lease_secs": 1800,
            "manager_ip": MANAGER_IP,
            "manager_allowed_ports": [8443],
            "protected_ips": ["198.51.100.1"],
            "reason_code": "c2_beacon",
        }))
        .unwrap();
        let out = run_repair_door(&cfg_on, &mut Cursor::new(&protected_body));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "target_ip_protected");

        // Loopback target IP attempt.
        let loopback_body = serde_json::to_vec(&serde_json::json!({
            "schema": SSH_HELPER_SCHEMA,
            "kind": "linux_nftables",
            "action": "quarantine",
            "placement": "gateway_forward",
            "lease_id": target.lease_id,
            "host_id": target.host_id,
            "target_ip": "127.0.0.1",
            "lease_secs": 1800,
            "manager_ip": MANAGER_IP,
            "manager_allowed_ports": [8443],
            "protected_ips": [],
            "reason_code": "c2_beacon",
        }))
        .unwrap();
        let out = run_repair_door(&cfg_on, &mut Cursor::new(&loopback_body));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "target_ip_loopback");

        // Out-of-range lease seconds attempt.
        let short_lease = serde_json::to_vec(&serde_json::json!({
            "schema": SSH_HELPER_SCHEMA,
            "kind": "linux_nftables",
            "action": "quarantine",
            "placement": "gateway_forward",
            "lease_id": target.lease_id,
            "host_id": target.host_id,
            "target_ip": TARGET_IP,
            "lease_secs": 10,
            "manager_ip": MANAGER_IP,
            "manager_allowed_ports": [8443],
            "protected_ips": [],
            "reason_code": "c2_beacon",
        }))
        .unwrap();
        let out = run_repair_door(&cfg_on, &mut Cursor::new(&short_lease));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "lease_secs_out_of_range");

        // Oversized (>64 KiB) stdin.
        let huge = vec![b' '; MAX_NFT_STDIN_BYTES + 1];
        let out = run_repair_door(&cfg_on, &mut Cursor::new(&huge));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "stdin_too_large");

        // Non-JSON stdin.
        let out = run_repair_door(&cfg_on, &mut Cursor::new(b"add table inet evil\n"));
        assert!(!out.ok);
        assert_eq!(parse_json(&out)["code"], "stdin_invalid_json");
        assert!(!marker.exists(), "nft was never invoked on any refused request");
    }

    #[test]
    fn audit_regressions_output_overflow_vault_fence_probe_paths_and_ipv6() {
        let h = harness();

        // 1. P2 #4: raw `.` and `//` in --vault / --nft-program are refused, and symlinked --nft-program
        //    is refused when --allow-nft is true.
        let mut dot_vault = base_config(&h, "spudguard-network-host probe");
        dot_vault.vault = PathBuf::from(format!("{}/./vault", h.base.display()));
        assert_eq!(parse_json(&run_repair_door(&dot_vault, &mut Cursor::new(b"")))["code"], "vault_path_invalid");

        let mut dbl_slash = base_config(&h, "spudguard-network-host probe");
        dbl_slash.vault = PathBuf::from(format!("{}//vault", h.base.display()));
        assert_eq!(parse_json(&run_repair_door(&dbl_slash, &mut Cursor::new(b"")))["code"], "vault_path_invalid");

        let real_nft = h.base.join("real-nft-ok");
        fs::write(
            &real_nft,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'nftables v1.0.9'; exit 0; fi\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&real_nft, fs::Permissions::from_mode(0o700)).unwrap();
        let sym_nft = h.base.join("sym-nft");
        std::os::unix::fs::symlink(&real_nft, &sym_nft).unwrap();
        let mut sym_cfg = base_config(&h, "spudguard-network-host probe");
        sym_cfg.allow_nft = true;
        sym_cfg.nft_program = sym_nft;
        assert_eq!(parse_json(&run_repair_door(&sym_cfg, &mut Cursor::new(b"")))["code"], "nft_program_symlink");

        // 2. P2 #3: `probe` succeeds with allow_nft=false and with allow_nft=true + valid nft --version.
        let probe_off = run_repair_door(&base_config(&h, "spudguard-network-host probe"), &mut Cursor::new(b""));
        assert!(probe_off.ok);
        assert_eq!(parse_json(&probe_off)["allow_nft"], false);
        assert_eq!(parse_json(&probe_off)["code"], "ready");

        let mut probe_on_cfg = base_config(&h, "spudguard-network-host probe");
        probe_on_cfg.allow_nft = true;
        probe_on_cfg.nft_program = real_nft.clone();
        let probe_on = run_repair_door(&probe_on_cfg, &mut Cursor::new(b""));
        assert!(probe_on.ok);
        assert_eq!(parse_json(&probe_on)["allow_nft"], true);
        assert_eq!(parse_json(&probe_on)["code"], "ready");

        // 3. P1 #2: line3 refuses targeting `--vault`, hides `--vault` from `inspect_recent_file_changes`,
        //    and refuses targeting `--nft-program`.
        let inner_vault = h.root.join("srv/repair-vault");
        fs::create_dir_all(h.root.join("srv")).unwrap();
        let secret_file = h.root.join("srv/normal.txt");
        fs::write(&secret_file, b"benign\n").unwrap();
        let mut fenced_cfg = RepairDoorConfig {
            vault: inner_vault.clone(),
            root: h.root.clone(),
            allow_nft: false,
            nft_program: h.root.join("opt/custom-nft"),
            command: Some(format!(
                "spudguard-network-host line3 {LEASE_A} quarantine_file_with_backup /srv/normal.txt"
            )),
        };
        fs::write(&fenced_cfg.nft_program, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&fenced_cfg.nft_program, fs::Permissions::from_mode(0o700)).unwrap();
        // Seed one vault snapshot so undo entries exist inside `/srv/repair-vault`.
        assert!(run_repair_door(&fenced_cfg, &mut Cursor::new(b"")).ok);
        // Inspecting `/srv` must NOT leak any path inside `/srv/repair-vault`.
        fenced_cfg.command = Some(format!("spudguard-network-host line3 {LEASE_B} inspect_recent_file_changes /srv"));
        let recent = run_repair_door(&fenced_cfg, &mut Cursor::new(b""));
        assert!(recent.ok);
        let recent_out = parse_json(&recent)["output"].as_str().unwrap_or("").to_owned();
        assert!(!recent_out.contains("repair-vault") && !recent_out.contains("undo-"), "vault leaked: {recent_out}");
        // Direct targeting of `--vault` and `--nft-program` is refused.
        fenced_cfg.command =
            Some(format!("spudguard-network-host line3 {LEASE_B} inspect_recent_file_changes /srv/repair-vault"));
        assert_eq!(
            parse_json(&run_repair_door(&fenced_cfg, &mut Cursor::new(b"")))["code"],
            "refused_protected_target"
        );
        fenced_cfg.command =
            Some(format!("spudguard-network-host line3 {LEASE_B} quarantine_file_with_backup /opt/custom-nft"));
        assert_eq!(
            parse_json(&run_repair_door(&fenced_cfg, &mut Cursor::new(b"")))["code"],
            "refused_protected_target"
        );

        // 4. P1 #1: >64 KiB `nft list set` output fails closed (`program_output_too_large`), never confirms release/status.
        let huge_nft = h.base.join("nft-huge");
        fs::write(
            &huge_nft,
            "#!/bin/sh\nif [ \"$1\" = \"-f\" ]; then cat >/dev/null; exit 0; fi\nprintf 'table inet spud_quarantine { set quarantined_v4 { elements = { '\ni=0\nwhile [ $i -lt 5500 ]; do\n  printf '198.51.100.1, '\n  i=$((i + 1))\ndone\nprintf '198.51.100.2 } } }\\n'\n",
        )
        .unwrap();
        fs::set_permissions(&huge_nft, fs::Permissions::from_mode(0o700)).unwrap();
        let mut huge_cfg = base_config(&h, "spudguard-network-host nft status");
        huge_cfg.allow_nft = true;
        huge_cfg.nft_program = huge_nft;
        let status_body = serde_json::to_vec(&serde_json::json!({
            "schema": SSH_HELPER_SCHEMA,
            "kind": "linux_nftables",
            "action": "status",
            "placement": "host_local",
            "lease_id": LEASE_A,
            "host_id": "web01.example.test",
            "target_ip": TARGET_IP,
            "lease_secs": 300,
            "manager_ip": MANAGER_IP,
            "manager_allowed_ports": [8443],
            "protected_ips": [],
            "reason_code": "c2_beacon",
        }))
        .unwrap();
        let huge_out = run_repair_door(&huge_cfg, &mut Cursor::new(&status_body));
        assert!(!huge_out.ok);
        assert_eq!(parse_json(&huge_out)["code"], "program_output_too_large");

        // 5. P3 #5: IPv6 canonical matching + no prefix/CIDR/range false positive in `lists_address`.
        let v6_listing = b"table inet spud_quarantine { set quarantined_v6 { elements = { 2001:0db8::1 timeout 5m, 2001:db8::10, 192.0.2.50/24, 192.0.2.50-192.0.2.60 } } }\n";
        assert!(lists_address(v6_listing, "2001:db8::1".parse().unwrap()));
        assert!(!lists_address(v6_listing, "2001:db8::2".parse().unwrap()));
        assert!(!lists_address(v6_listing, "192.0.2.50".parse().unwrap()), "CIDR/range must not match bare IP");
    }
}
