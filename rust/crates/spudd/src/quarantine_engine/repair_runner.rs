//! Confined Line 3 tool executors for a quarantined host (Wave 35F).
//!
//! `spud_ai::quarantine_repair::run_quarantine_session` decides *which* call may run; an executor
//! here decides *how*, and refuses again on its own:
//!
//! - every call is re-validated ([`QuarantineToolCall::validate`]) and every path is mapped below
//!   the executor's root without following a symbolic link anywhere on the way;
//! - nothing runs through a shell: read-only views either run natively (file hashes, recent
//!   changes) or as a fixed argv with a cleared environment, a timeout and a capped output that
//!   [`QuarantineToolResult::new`] redacts;
//! - every repair writes an exact-undo snapshot first (`undo-<lease_id>-<seq>` in an owner-only
//!   vault: the original path, mode, owner, size and SHA-256, and the bytes themselves), and acts
//!   only once the snapshot is on disk and verified; a unit's prior state and an address's prior
//!   membership are read first, and a probe that fails refuses the repair (it is never read as
//!   "off"). Every repair is checked afterwards. [`QuarantineToolVerb::ExactUndoRepair`]
//!   restores from that snapshot atomically (a temporary in the same directory, checked, then
//!   renamed) and never over a file that came back in the meantime, and succeeds only once the
//!   restored state is read back and matches the snapshot;
//! - an executor serves one lease: it is bound once ([`ConfinedToolExecutor::bind_lease`]) and
//!   refuses another lease's session or undo handle;
//! - a program's output is redacted as a whole before any cut, and each line is kept short.
//!
//! [`LocalConfinedExecutor`] works on this machine (or on a mounted root in a drill).
//! [`SshForcedCommandToolExecutor`] asks the quarantined host's own forced-command helper,
//! passing the validated verb and target as discrete words.
//!
//! [`QuarantineToolVerb::ExactUndoRepair`]: spud_ai::quarantine_repair::RepairToolVerb::ExactUndoRepair

use super::drivers::{SshDestination, parse_ssh_destination, ssh_argv};
use serde::{Deserialize, Serialize};
use spud_ai::quarantine_repair::{ConfinedToolExecutor, QuarantineToolCall, QuarantineToolResult, RepairToolVerb, redact_tool_output};
use spud_proto::digest::Sha256Hasher;
use spud_response::action_playbooks::QuarantineToolVerb;
use spud_store::fs::{ensure_private_dir, sync_dir};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Schema of a vault manifest.
pub const UNDO_SNAPSHOT_SCHEMA: &str = "spudguard.undo-snapshot.v1";
/// Largest file a repair may move into the vault.
pub const MAX_QUARANTINE_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Largest file hashed by `check_file_sha256`.
const MAX_HASH_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Largest manifest read.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
/// Most bytes of a program's output read (the result is then redacted, and only then cut).
const MAX_RAW_OUTPUT: usize = 64 * 1024;
/// Longest line of a program's output kept (after redaction).
const MAX_VIEW_LINE_CHARS: usize = 240;
/// Default program timeout.
const DEFAULT_TOOL_TIMEOUT_SECS: u64 = 15;
/// Recent-change walk limits.
const RECENT_MAX_DEPTH: usize = 3;
const RECENT_MAX_VISITED: usize = 5000;
const RECENT_SHOWN: usize = 40;
/// The directory `inspect_recent_file_changes` looks at when no target is given.
const RECENT_DEFAULT_DIR: &str = "/etc";
const PAYLOAD: &str = "payload";
const MANIFEST: &str = "manifest.json";
const RESTORED: &str = "restored";
/// `nft` table the executor's own address blocks live in.
pub const LINE3_NFT_TABLE: &str = "spud_line3_block";

/// Programs a local executor runs (argv only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalPrograms {
    /// `ss`.
    pub ss: PathBuf,
    /// `systemctl`.
    pub systemctl: PathBuf,
    /// `ps`.
    pub ps: PathBuf,
    /// `journalctl`.
    pub journalctl: PathBuf,
    /// `nft`.
    pub nft: PathBuf,
}

impl Default for LocalPrograms {
    fn default() -> Self {
        LocalPrograms {
            ss: PathBuf::from("/usr/bin/ss"),
            systemctl: PathBuf::from("/usr/bin/systemctl"),
            ps: PathBuf::from("/usr/bin/ps"),
            journalctl: PathBuf::from("/usr/bin/journalctl"),
            nft: PathBuf::from("/usr/sbin/nft"),
        }
    }
}

/// What a vault entry undoes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UndoSnapshotKind {
    /// A file moved into the vault.
    File {
        /// The path as Line 3 named it.
        original_path: String,
        /// Permission bits.
        mode: u32,
        /// Owner.
        uid: u32,
        /// Group.
        gid: u32,
        /// Bytes.
        size: u64,
        /// SHA-256 of the bytes.
        sha256: String,
    },
    /// A unit stopped and disabled.
    Unit {
        /// The unit.
        unit: String,
        /// Whether it was enabled (read, never assumed).
        was_enabled: bool,
        /// Whether it was active (read, never assumed).
        was_active: bool,
    },
    /// An address blocked.
    BlockIp {
        /// The address.
        ip: String,
        /// Whether it was already in the executor's block set (then the undo leaves it there).
        #[serde(default)]
        was_member: bool,
    },
}

/// A vault manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndoManifest {
    /// [`UNDO_SNAPSHOT_SCHEMA`].
    pub schema: String,
    /// The handle.
    pub undo_id: String,
    /// The lease.
    pub lease_id: String,
    /// The repair verb.
    pub verb: String,
    /// Unix seconds.
    pub at: i64,
    /// What to undo.
    pub snapshot: UndoSnapshotKind,
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX)).unwrap_or(0)
}

fn refuse(code: &str) -> QuarantineToolResult {
    QuarantineToolResult::new(false, code, "", None)
}

pub(crate) fn is_lease_slug(s: &str) -> bool {
    let b = s.as_bytes();
    (4..=64).contains(&b.len())
        && b.first().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// Run a fixed argv with a cleared environment and a timeout; keep at most [`MAX_RAW_OUTPUT`]
/// bytes of its standard output. Returns whether it exited 0, and the output.
pub(crate) fn run_bounded(program: &Path, args: &[String], timeout: Duration) -> Result<(bool, Vec<u8>), String> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("SYSTEMD_PAGER", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "program_spawn_failed".to_owned())?;
    let stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(s) = stdout {
            let cap = u64::try_from(MAX_RAW_OUTPUT).unwrap_or(u64::MAX);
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
                return Err("program_wait_failed".to_owned());
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    match status {
        Some(status) => Ok((status.success(), out)),
        None => Err("program_timeout".to_owned()),
    }
}

/// Runs the allowlisted verbs on this machine, or on a root mounted at `root` for a drill.
#[derive(Debug)]
pub struct LocalConfinedExecutor {
    root: PathBuf,
    vault_dir: PathBuf,
    lease_id: OnceLock<String>,
    seq: AtomicU32,
    scratch_seq: AtomicU32,
    programs: LocalPrograms,
    timeout: Duration,
}

/// Bind `cell` to `lease_id` once; the same lease again is fine, another is refused.
fn bind_once(cell: &OnceLock<String>, lease_id: &str) -> Result<(), &'static str> {
    if !is_lease_slug(lease_id) {
        return Err("lease_id_invalid");
    }
    let bound = cell.get_or_init(|| lease_id.to_owned());
    if bound == lease_id { Ok(()) } else { Err("executor_bound_to_other_lease") }
}

/// Whether `id` is an undo handle of `lease_id` (`undo-<lease_id>-<seq>`).
pub(crate) fn undo_id_of_lease(id: &str, lease_id: &str) -> bool {
    id.strip_prefix("undo-")
        .and_then(|rest| rest.strip_prefix(lease_id))
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|seq| !seq.is_empty() && seq.bytes().all(|b| b.is_ascii_digit()))
}

impl LocalConfinedExecutor {
    /// An executor bound to `lease_id`, acting below `root` (`/` on a live machine) and keeping
    /// its undo snapshots in the owner-only `vault_dir` (created `0700` if missing).
    pub fn new(root: PathBuf, vault_dir: PathBuf, lease_id: &str) -> Result<Self, String> {
        let executor = Self::for_next_lease(root, vault_dir)?;
        bind_once(&executor.lease_id, lease_id).map_err(str::to_owned)?;
        Ok(executor)
    }

    /// An executor not yet bound to a lease: the coordinator binds it to the lease it
    /// quarantined, once ([`ConfinedToolExecutor::bind_lease`]); until then it runs nothing.
    pub fn for_next_lease(root: PathBuf, vault_dir: PathBuf) -> Result<Self, String> {
        if !root.is_absolute() || !vault_dir.is_absolute() {
            return Err("executor_path_not_absolute".to_owned());
        }
        ensure_private_dir(&vault_dir).map_err(|e| format!("undo_vault_{}", e.code()))?;
        Ok(LocalConfinedExecutor {
            root,
            vault_dir,
            lease_id: OnceLock::new(),
            seq: AtomicU32::new(1),
            scratch_seq: AtomicU32::new(1),
            programs: LocalPrograms::default(),
            timeout: Duration::from_secs(DEFAULT_TOOL_TIMEOUT_SECS),
        })
    }

    /// The lease this executor serves, once bound.
    pub fn lease_id(&self) -> Option<&str> {
        self.lease_id.get().map(String::as_str)
    }

    fn bound_lease(&self) -> Result<&str, &'static str> {
        self.lease_id().ok_or("executor_not_bound")
    }

    /// Use other programs (a drill or test).
    pub fn with_programs(mut self, programs: LocalPrograms) -> Self {
        self.programs = programs;
        self
    }

    /// The undo vault.
    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    fn live_root(&self) -> bool {
        self.root == Path::new("/")
    }

    /// Map an absolute target path below the root, refusing `..`, `.` and any symbolic link on
    /// the way (the last component included).
    fn real_path(&self, path: &str) -> Result<PathBuf, &'static str> {
        let p = Path::new(path);
        if !p.is_absolute() {
            return Err("invalid_target");
        }
        let mut real = self.root.clone();
        for comp in p.components() {
            match comp {
                Component::RootDir => {}
                Component::Normal(name) => {
                    real.push(name);
                    match fs::symlink_metadata(&real) {
                        Ok(m) if m.file_type().is_symlink() => return Err("refused_symlink"),
                        _ => {}
                    }
                }
                _ => return Err("invalid_target"),
            }
        }
        if real == self.vault_dir || real.starts_with(&self.vault_dir) {
            return Err("refused_protected_target");
        }
        Ok(real)
    }

    fn shown_path(&self, real: &Path) -> String {
        match real.strip_prefix(&self.root) {
            Ok(rel) => format!("/{}", rel.display()),
            Err(_) => real.display().to_string(),
        }
    }

    /// A fresh vault entry directory `undo-<lease>-<seq>`, created `0700`.
    fn new_vault_entry(&self) -> Result<(String, PathBuf), &'static str> {
        let lease_id = self.bound_lease()?;
        for _ in 0..10_000 {
            let n = self.seq.fetch_add(1, Ordering::SeqCst);
            let id = format!("undo-{lease_id}-{n}");
            let dir = self.vault_dir.join(&id);
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok((id, dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err("undo_vault_unwritable"),
            }
        }
        Err("undo_vault_full")
    }

    fn write_new_private(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|_| "undo_vault_unwritable")?;
        f.write_all(bytes).map_err(|_| "undo_vault_unwritable")?;
        f.sync_all().map_err(|_| "undo_vault_unwritable")
    }

    fn write_manifest(&self, dir: &Path, manifest: &UndoManifest) -> Result<(), &'static str> {
        let bytes = serde_json::to_vec_pretty(manifest).map_err(|_| "undo_vault_unwritable")?;
        Self::write_new_private(&dir.join(MANIFEST), &bytes)?;
        sync_dir(dir).map_err(|_| "undo_vault_unwritable")
    }

    fn manifest(&self, id: &str, verb: RepairToolVerb, snapshot: UndoSnapshotKind) -> UndoManifest {
        UndoManifest {
            schema: UNDO_SNAPSHOT_SCHEMA.to_owned(),
            undo_id: id.to_owned(),
            lease_id: self.lease_id().unwrap_or_default().to_owned(),
            verb: verb.code().to_owned(),
            at: unix_now(),
            snapshot,
        }
    }

    /// Copy `from` into a new `0600` file `to`, hashing; returns the digest and the size.
    fn copy_hashing(from: &mut File, to: &Path, max: u64) -> Result<(String, u64), &'static str> {
        let mut out = OpenOptions::new().write(true).create_new(true).mode(0o600).open(to).map_err(|_| "undo_vault_unwritable")?;
        let mut hasher = Sha256Hasher::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = from.read(&mut buf).map_err(|_| "target_unreadable")?;
            if n == 0 {
                break;
            }
            let chunk = buf.get(..n).ok_or("target_unreadable")?;
            total = total.saturating_add(n as u64);
            if total > max {
                return Err("target_too_large");
            }
            hasher.update(chunk);
            out.write_all(chunk).map_err(|_| "undo_vault_unwritable")?;
        }
        out.sync_all().map_err(|_| "undo_vault_unwritable")?;
        Ok((hasher.finish().as_str().to_owned(), total))
    }

    fn hash_file(path: &Path, max: u64) -> Result<(String, u64), &'static str> {
        let mut f = File::open(path).map_err(|_| "target_unreadable")?;
        let mut hasher = Sha256Hasher::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = f.read(&mut buf).map_err(|_| "target_unreadable")?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max {
                return Err("target_too_large");
            }
            hasher.update(buf.get(..n).ok_or("target_unreadable")?);
        }
        Ok((hasher.finish().as_str().to_owned(), total))
    }

    fn quarantine_file(&self, target: &str) -> Result<QuarantineToolResult, &'static str> {
        QuarantineToolVerb::QuarantineFileWithBackup.validate_target_arg(target)?;
        let real = self.real_path(target)?;
        let before = fs::symlink_metadata(&real).map_err(|_| "target_missing")?;
        if !before.file_type().is_file() {
            return Err("target_not_regular_file");
        }
        if before.len() > MAX_QUARANTINE_FILE_BYTES {
            return Err("target_too_large");
        }
        let mut source = File::open(&real).map_err(|_| "target_unreadable")?;
        let opened = source.metadata().map_err(|_| "target_unreadable")?;
        if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) {
            return Err("target_changed");
        }
        let (id, dir) = self.new_vault_entry()?;
        let payload = dir.join(PAYLOAD);
        let result = (|| {
            let (sha, size) = Self::copy_hashing(&mut source, &payload, MAX_QUARANTINE_FILE_BYTES)?;
            let (check, _) = Self::hash_file(&payload, MAX_QUARANTINE_FILE_BYTES)?;
            if check != sha {
                return Err("undo_snapshot_unverified");
            }
            let snapshot = UndoSnapshotKind::File {
                original_path: target.to_owned(),
                mode: before.mode() & 0o7777,
                uid: before.uid(),
                gid: before.gid(),
                size,
                sha256: sha.clone(),
            };
            self.write_manifest(&dir, &self.manifest(&id, RepairToolVerb::QuarantineFileWithBackup, snapshot))?;
            // The snapshot is on disk and verified: only now is the original taken away, and only
            // if it is still the same file.
            let now_meta = fs::symlink_metadata(&real).map_err(|_| "target_changed")?;
            if (now_meta.dev(), now_meta.ino(), now_meta.len()) != (before.dev(), before.ino(), size) {
                return Err("target_changed");
            }
            fs::remove_file(&real).map_err(|_| "target_unremovable")?;
            if let Some(parent) = real.parent() {
                let _ = sync_dir(parent);
            }
            Ok((sha, size))
        })();
        match result {
            Ok((sha, size)) => Ok(QuarantineToolResult::new(
                true,
                "file_quarantined",
                &format!("moved {} ({size} bytes, sha256 {sha}) into undo snapshot {id}", self.shown_path(&real)),
                Some(id),
            )),
            Err(code) => {
                // Nothing was removed: drop the partial snapshot.
                let _ = fs::remove_dir_all(&dir);
                Err(code)
            }
        }
    }

    fn read_manifest(&self, id: &str) -> Result<(PathBuf, UndoManifest), &'static str> {
        let ok = id.starts_with("undo-") && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !ok {
            return Err("undo_snapshot_id_invalid");
        }
        let lease_id = self.bound_lease()?;
        if !undo_id_of_lease(id, lease_id) {
            return Err("undo_snapshot_other_lease");
        }
        let dir = self.vault_dir.join(id);
        let meta = fs::symlink_metadata(&dir).map_err(|_| "unknown_undo_snapshot")?;
        if !meta.is_dir() {
            return Err("unknown_undo_snapshot");
        }
        let path = dir.join(MANIFEST);
        let m = fs::symlink_metadata(&path).map_err(|_| "undo_manifest_missing")?;
        if !m.is_file() || m.len() > MAX_MANIFEST_BYTES {
            return Err("undo_manifest_invalid");
        }
        let bytes = fs::read(&path).map_err(|_| "undo_manifest_invalid")?;
        let manifest: UndoManifest = serde_json::from_slice(&bytes).map_err(|_| "undo_manifest_invalid")?;
        if manifest.schema != UNDO_SNAPSHOT_SCHEMA || manifest.undo_id != id {
            return Err("undo_manifest_invalid");
        }
        if manifest.lease_id != lease_id {
            return Err("undo_snapshot_other_lease");
        }
        Ok((dir, manifest))
    }

    fn undo(&self, id: &str) -> Result<QuarantineToolResult, &'static str> {
        let (dir, manifest) = self.read_manifest(id)?;
        if fs::symlink_metadata(dir.join(RESTORED)).is_ok() {
            return Err("undo_already_restored");
        }
        let shown = match &manifest.snapshot {
            UndoSnapshotKind::File { original_path, mode, uid, gid, size, sha256 } => {
                let real = self.real_path(original_path)?;
                if fs::symlink_metadata(&real).is_ok() {
                    return Err("undo_target_exists");
                }
                let parent = real.parent().ok_or("undo_parent_missing")?;
                if !fs::symlink_metadata(parent).is_ok_and(|m| m.is_dir()) {
                    return Err("undo_parent_missing");
                }
                let name = real.file_name().ok_or("invalid_target")?;
                let mut tmp_name = std::ffi::OsString::from(".spudguard-undo-");
                tmp_name.push(id);
                tmp_name.push("-");
                tmp_name.push(name);
                let tmp = parent.join(tmp_name);
                let mut payload = File::open(dir.join(PAYLOAD)).map_err(|_| "undo_payload_missing")?;
                let restored = (|| {
                    let (got, got_size) = Self::copy_hashing(&mut payload, &tmp, MAX_QUARANTINE_FILE_BYTES)?;
                    if &got != sha256 || got_size != *size {
                        return Err("undo_payload_mismatch");
                    }
                    fs::set_permissions(&tmp, fs::Permissions::from_mode(*mode)).map_err(|_| "undo_restore_failed")?;
                    if spud_store::fs::current_uid() == 0 {
                        std::os::unix::fs::chown(&tmp, Some(*uid), Some(*gid)).map_err(|_| "undo_restore_failed")?;
                    }
                    if fs::symlink_metadata(&real).is_ok() {
                        return Err("undo_target_exists");
                    }
                    fs::rename(&tmp, &real).map_err(|_| "undo_restore_failed")?;
                    let _ = sync_dir(parent);
                    Ok(())
                })();
                if let Err(code) = restored {
                    let _ = fs::remove_file(&tmp);
                    return Err(code);
                }
                // Read back what is now at the path: the same bytes, size and mode (and owner
                // when restored as root), or the undo did not happen.
                let back = fs::symlink_metadata(&real).map_err(|_| "undo_restore_unverified")?;
                let owner_ok = spud_store::fs::current_uid() != 0 || (back.uid(), back.gid()) == (*uid, *gid);
                if !back.file_type().is_file() || back.len() != *size || back.mode() & 0o7777 != *mode & 0o7777 || !owner_ok {
                    return Err("undo_restore_unverified");
                }
                let (back_sha, back_size) = Self::hash_file(&real, MAX_QUARANTINE_FILE_BYTES).map_err(|_| "undo_restore_unverified")?;
                if &back_sha != sha256 || back_size != *size {
                    return Err("undo_restore_unverified");
                }
                format!("restored {original_path} ({size} bytes, sha256 {sha256}, mode {mode:o}; read back and verified)")
            }
            UndoSnapshotKind::Unit { unit, was_enabled, was_active } => {
                if !self.live_root() {
                    return Err("unit_verbs_need_live_root");
                }
                if *was_enabled {
                    self.systemctl(&["enable", "--", unit])?;
                }
                if *was_active {
                    self.systemctl(&["start", "--", unit])?;
                }
                let now = self.unit_state(unit)?;
                if now != (*was_enabled, *was_active) {
                    return Err("undo_restore_unverified");
                }
                format!("restored unit {unit} (enabled={was_enabled}, active={was_active}; read back and verified)")
            }
            UndoSnapshotKind::BlockIp { ip, was_member } => {
                if !self.live_root() {
                    return Err("block_verbs_need_live_root");
                }
                let addr: std::net::IpAddr = ip.parse().map_err(|_| "undo_manifest_invalid")?;
                if !*was_member {
                    let set = if addr.is_ipv4() { "blocked_v4" } else { "blocked_v6" };
                    let script = format!("delete element inet {LINE3_NFT_TABLE} {set} {{ {addr} }}\n");
                    self.nft_script(&script)?;
                }
                if self.block_member(addr)? != *was_member {
                    return Err("undo_restore_unverified");
                }
                if *was_member { format!("left {ip} blocked, as it was before") } else { format!("unblocked {ip}; read back and verified") }
            }
        };
        Self::write_new_private(&dir.join(RESTORED), format!("{}\n", unix_now()).as_bytes())?;
        Ok(QuarantineToolResult::new(true, "undo_restored", &format!("{shown} from undo snapshot {id}"), None))
    }

    fn systemctl(&self, args: &[&str]) -> Result<Vec<u8>, &'static str> {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        match run_bounded(&self.programs.systemctl, &args, self.timeout) {
            Ok((true, out)) => Ok(out),
            _ => Err("systemctl_failed"),
        }
    }

    /// Whether `unit` is enabled and active now. A probe that fails, or an answer that is not
    /// one of systemd's known states, is an error, never "off".
    fn unit_state(&self, unit: &str) -> Result<(bool, bool), &'static str> {
        let probe = |verb: &str| -> Result<String, &'static str> {
            let args = vec![verb.to_owned(), "--".to_owned(), unit.to_owned()];
            // `is-enabled`/`is-active` exit non-zero for "disabled"/"inactive": the answer is the
            // word they print, and only a missing or unknown word fails.
            let (_, out) = run_bounded(&self.programs.systemctl, &args, self.timeout).map_err(|_| "unit_probe_failed")?;
            Ok(String::from_utf8_lossy(&out).lines().next().unwrap_or_default().trim().to_owned())
        };
        let enabled = match probe("is-enabled")?.as_str() {
            "enabled" | "enabled-runtime" => true,
            "disabled" | "static" | "masked" | "masked-runtime" | "indirect" | "generated" | "transient" | "linked"
            | "linked-runtime" | "alias" => false,
            _ => return Err("unit_probe_failed"),
        };
        let active = match probe("is-active")?.as_str() {
            "active" | "activating" | "reloading" | "refreshing" | "deactivating" => true,
            "inactive" | "failed" => false,
            _ => return Err("unit_probe_failed"),
        };
        Ok((enabled, active))
    }

    /// Whether `addr` is in the executor's block set now. A table that does not exist (and is
    /// confirmed absent) means no; a probe that fails is an error.
    fn block_member(&self, addr: std::net::IpAddr) -> Result<bool, &'static str> {
        let table = ["list".to_owned(), "table".to_owned(), "inet".to_owned(), LINE3_NFT_TABLE.to_owned()];
        match run_bounded(&self.programs.nft, &table, self.timeout) {
            Ok((true, out)) => Ok(super::drivers::lists_address(&out, addr)),
            Ok((false, _)) => {
                let tables = ["list".to_owned(), "tables".to_owned()];
                match run_bounded(&self.programs.nft, &tables, self.timeout) {
                    Ok((true, out)) if !String::from_utf8_lossy(&out).split_whitespace().any(|w| w == LINE3_NFT_TABLE) => Ok(false),
                    _ => Err("block_probe_failed"),
                }
            }
            Err(_) => Err("block_probe_failed"),
        }
    }

    fn nft_script(&self, script: &str) -> Result<(), &'static str> {
        // `nft -f <file>` with the script in a private temporary: argv only, no shell.
        let lease = self.bound_lease()?;
        let tmp = self.vault_dir.join(format!(".nft-{lease}-{}.nft", self.scratch_seq.fetch_add(1, Ordering::SeqCst)));
        Self::write_new_private(&tmp, script.as_bytes())?;
        let out = run_bounded(&self.programs.nft, &["-f".to_owned(), tmp.display().to_string()], self.timeout);
        let _ = fs::remove_file(&tmp);
        match out {
            Ok((true, _)) => Ok(()),
            _ => Err("nft_failed"),
        }
    }

    fn stop_unit(&self, unit: &str) -> Result<QuarantineToolResult, &'static str> {
        QuarantineToolVerb::StopAndDisableUnit.validate_target_arg(unit)?;
        if !self.live_root() {
            return Err("unit_verbs_need_live_root");
        }
        // The prior state is read, never assumed: a failed probe refuses the repair.
        let (was_enabled, was_active) = self.unit_state(unit)?;
        let (id, dir) = self.new_vault_entry()?;
        let snapshot = UndoSnapshotKind::Unit { unit: unit.to_owned(), was_enabled, was_active };
        if let Err(code) = self.write_manifest(&dir, &self.manifest(&id, RepairToolVerb::StopAndDisableUnit, snapshot)) {
            let _ = fs::remove_dir_all(&dir);
            return Err(code);
        }
        // From here the host may have changed: every answer keeps the undo handle.
        let unverified = |code: &str| QuarantineToolResult::new(false, code, &format!("{unit} may have changed (undo snapshot {id})"), Some(id.clone()));
        if self.systemctl(&["disable", "--now", "--", unit]).is_err() {
            return Ok(unverified("systemctl_failed"));
        }
        match self.unit_state(unit) {
            Ok((false, false)) => {}
            Ok(_) => return Ok(unverified("unit_stop_unverified")),
            Err(code) => return Ok(unverified(code)),
        }
        Ok(QuarantineToolResult::new(true, "unit_stopped", &format!("stopped and disabled {unit}; read back (undo snapshot {id})"), Some(id)))
    }

    fn block_ip(&self, ip: &str) -> Result<QuarantineToolResult, &'static str> {
        QuarantineToolVerb::BlockRemoteIp.validate_target_arg(ip)?;
        if !self.live_root() {
            return Err("block_verbs_need_live_root");
        }
        let addr: std::net::IpAddr = ip.parse().map_err(|_| "invalid_target")?;
        let addr = addr.to_canonical();
        let was_member = self.block_member(addr)?;
        let (id, dir) = self.new_vault_entry()?;
        let snapshot = UndoSnapshotKind::BlockIp { ip: addr.to_string(), was_member };
        if let Err(code) = self.write_manifest(&dir, &self.manifest(&id, RepairToolVerb::BlockRemoteIp, snapshot)) {
            let _ = fs::remove_dir_all(&dir);
            return Err(code);
        }
        let t = LINE3_NFT_TABLE;
        let set = if addr.is_ipv4() { "blocked_v4" } else { "blocked_v6" };
        let script = format!(
            "add table inet {t}\n\
             add set inet {t} blocked_v4 {{ type ipv4_addr; }}\n\
             add set inet {t} blocked_v6 {{ type ipv6_addr; }}\n\
             add chain inet {t} output {{ type filter hook output priority filter - 4; policy accept; }}\n\
             add chain inet {t} input {{ type filter hook input priority filter - 4; policy accept; }}\n\
             flush chain inet {t} output\n\
             flush chain inet {t} input\n\
             add rule inet {t} output ip daddr @blocked_v4 drop\n\
             add rule inet {t} output ip6 daddr @blocked_v6 drop\n\
             add rule inet {t} input ip saddr @blocked_v4 drop\n\
             add rule inet {t} input ip6 saddr @blocked_v6 drop\n\
             add element inet {t} {set} {{ {addr} }}\n"
        );
        let unverified = |code: &str| QuarantineToolResult::new(false, code, &format!("{addr} may be blocked (undo snapshot {id})"), Some(id.clone()));
        if let Err(code) = self.nft_script(&script) {
            return Ok(unverified(code));
        }
        match self.block_member(addr) {
            Ok(true) => {}
            Ok(false) => return Ok(unverified("block_unverified")),
            Err(code) => return Ok(unverified(code)),
        }
        Ok(QuarantineToolResult::new(true, "ip_blocked", &format!("blocked {addr} on this host; read back (undo snapshot {id})"), Some(id)))
    }

    fn recent_changes(&self, dir: Option<&str>) -> Result<QuarantineToolResult, &'static str> {
        let dir = dir.unwrap_or(RECENT_DEFAULT_DIR);
        let real = self.real_path(dir)?;
        let meta = fs::symlink_metadata(&real).map_err(|_| "target_missing")?;
        if !meta.is_dir() {
            return Err("target_not_directory");
        }
        let mut found: Vec<(i64, u64, PathBuf)> = Vec::new();
        let mut stack: Vec<(PathBuf, usize)> = vec![(real, 0)];
        let mut visited = 0usize;
        while let Some((d, depth)) = stack.pop() {
            let Ok(entries) = fs::read_dir(&d) else { continue };
            for entry in entries.flatten() {
                visited += 1;
                if visited > RECENT_MAX_VISITED {
                    break;
                }
                let Ok(m) = entry.metadata() else { continue };
                if m.file_type().is_symlink() {
                    continue;
                }
                let entry_path = entry.path();
                if entry_path == self.vault_dir || entry_path.starts_with(&self.vault_dir) {
                    continue;
                }
                if m.is_dir() {
                    if depth < RECENT_MAX_DEPTH {
                        stack.push((entry_path, depth + 1));
                    }
                } else if m.is_file() {
                    found.push((m.mtime(), m.len(), entry_path));
                }
            }
            if visited > RECENT_MAX_VISITED {
                break;
            }
        }
        found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.cmp(&b.2)));
        let mut out = format!("newest changes under {dir} (visited {visited}, depth <= {RECENT_MAX_DEPTH}):\n");
        for (mtime, size, path) in found.iter().take(RECENT_SHOWN) {
            out.push_str(&format!("{mtime} {size:>10} {}\n", self.shown_path(path)));
        }
        Ok(QuarantineToolResult::new(true, "recent_changes", &out, None))
    }

    fn file_sha256(&self, path: &str) -> Result<QuarantineToolResult, &'static str> {
        let real = self.real_path(path)?;
        let meta = fs::symlink_metadata(&real).map_err(|_| "target_missing")?;
        if !meta.is_file() {
            return Err("target_not_regular_file");
        }
        let (sha, size) = Self::hash_file(&real, MAX_HASH_FILE_BYTES)?;
        Ok(QuarantineToolResult::new(true, "file_hashed", &format!("{sha}  {path}  ({size} bytes, mode {:o})", meta.mode() & 0o7777), None))
    }

    fn program_view(&self, program: &Path, args: Vec<String>, code: &str) -> Result<QuarantineToolResult, &'static str> {
        let (ok, out) = run_bounded(program, &args, self.timeout).map_err(|_| "inspection_failed")?;
        // Redacted as a whole first (a cut never splits a secret out of its pattern), then each
        // line is kept short; the result is cut to its size on a character boundary.
        let text = shorten_lines(&redact_tool_output(&String::from_utf8_lossy(&out)));
        Ok(QuarantineToolResult::new(ok, if ok { code } else { "inspection_nonzero_exit" }, &text, None))
    }

    fn run_call(&self, call: &QuarantineToolCall) -> Result<QuarantineToolResult, &'static str> {
        self.bound_lease()?;
        let target = call.target.as_deref();
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        let p = &self.programs;
        match call.verb {
            RepairToolVerb::InspectListeningPorts => self.program_view(&p.ss, s(&["-H", "-ltnup"]), "listening_ports"),
            RepairToolVerb::InspectSystemdUnits => {
                let args = match target {
                    Some(unit) => s(&["status", "--no-pager", "--lines=0", "--", unit]),
                    None => s(&["list-units", "--no-pager", "--plain", "--no-legend", "--type=service", "--state=running"]),
                };
                self.program_view(&p.systemctl, args, "systemd_units")
            }
            RepairToolVerb::InspectRecentFileChanges => self.recent_changes(target),
            RepairToolVerb::CheckFileSha256 => self.file_sha256(target.ok_or("target_required")?),
            RepairToolVerb::InspectActiveConnections => {
                let mut args = s(&["-H", "-tnp", "state", "established"]);
                if let Some(ip) = target {
                    args.extend(s(&["dst", ip]));
                }
                self.program_view(&p.ss, args, "active_connections")
            }
            RepairToolVerb::InspectProcessTree => {
                let args = match target {
                    Some(pid) => s(&["-o", "pid,ppid,user,etime,args", "-p", pid, "--ppid", pid]),
                    None => s(&["-e", "-o", "pid,ppid,user,etime,args", "--forest"]),
                };
                self.program_view(&p.ps, args, "process_tree")
            }
            RepairToolVerb::ReadJournalTail => {
                let mut args = s(&["--no-pager", "-n", "60", "-o", "short-iso"]);
                if let Some(unit) = target {
                    args.extend(s(&["-u", unit]));
                }
                self.program_view(&p.journalctl, args, "journal_tail")
            }
            RepairToolVerb::StopAndDisableUnit => self.stop_unit(target.ok_or("target_required")?),
            RepairToolVerb::QuarantineFileWithBackup => self.quarantine_file(target.ok_or("target_required")?),
            RepairToolVerb::BlockRemoteIp => self.block_ip(target.ok_or("target_required")?),
            RepairToolVerb::ExactUndoRepair => self.undo(target.ok_or("target_required")?),
        }
    }
}

/// Every line cut to [`MAX_VIEW_LINE_CHARS`] characters (a long command line or journal line
/// adds little and may carry data).
fn shorten_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_RAW_OUTPUT));
    for line in text.lines() {
        if line.chars().count() > MAX_VIEW_LINE_CHARS {
            out.extend(line.chars().take(MAX_VIEW_LINE_CHARS));
            out.push_str(" [cut]");
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

impl ConfinedToolExecutor for LocalConfinedExecutor {
    fn bind_lease(&self, lease_id: &str) -> Result<(), &'static str> {
        bind_once(&self.lease_id, lease_id)
    }

    fn execute(&self, call: &QuarantineToolCall) -> QuarantineToolResult {
        if let Err(code) = call.validate(true, &RepairToolVerb::ALL) {
            return refuse(code);
        }
        match self.run_call(call) {
            Ok(result) => result,
            Err(code) => refuse(code),
        }
    }
}

/// What a forced-command Line 3 helper answers on standard output.
#[derive(Debug, Deserialize)]
struct HelperAnswer {
    ok: bool,
    code: String,
    #[serde(default)]
    output: String,
    #[serde(default)]
    undo_snapshot_id: Option<String>,
}

/// Asks the quarantined host's own forced-command helper (an SSH key restricted to one command,
/// pinned host key) to run a verb. The verb and target go as discrete words after
/// `spudguard-network-host line3 <lease_id> <verb> [target]`; the helper itself keeps the undo vault on that host.
#[derive(Clone, Debug)]
pub struct SshForcedCommandToolExecutor {
    ssh_program: PathBuf,
    dest: SshDestination,
    key_path: PathBuf,
    known_hosts: PathBuf,
    timeout: Duration,
    lease_id: OnceLock<String>,
}

impl SshForcedCommandToolExecutor {
    /// An executor reaching `endpoint` (`ssh://[user@]host[:port]`) with the owner-only key at
    /// `key_path` and the pinned `known_hosts`.
    pub fn new(endpoint: &str, key_path: PathBuf, known_hosts: PathBuf) -> Result<Self, String> {
        let rest = endpoint.strip_prefix("ssh://").ok_or_else(|| "ssh_endpoint_invalid".to_owned())?;
        let dest = parse_ssh_destination(rest)?;
        spud_store::fs::check_private_file(&key_path, spud_store::fs::ModeRule::OwnerOnly).map_err(|e| format!("key_file_{}", e.code()))?;
        spud_store::fs::check_private_file(&known_hosts, spud_store::fs::ModeRule::OwnerOnly).map_err(|e| format!("known_hosts_{}", e.code()))?;
        Ok(SshForcedCommandToolExecutor {
            ssh_program: PathBuf::from(super::drivers::DEFAULT_SSH_PROGRAM),
            dest,
            key_path,
            known_hosts,
            timeout: Duration::from_secs(DEFAULT_TOOL_TIMEOUT_SECS + 15),
            lease_id: OnceLock::new(),
        })
    }

    /// Use another `ssh` (a test stand-in).
    pub fn with_ssh_program(mut self, program: PathBuf) -> Self {
        self.ssh_program = program;
        self
    }

    /// The exact argv `ssh` gets for `call` (validated first, and bound to a lease so the
    /// helper can bind any undo snapshot handle to `undo-<lease_id>-<seq>`).
    pub fn argv_for(&self, call: &QuarantineToolCall) -> Result<Vec<String>, String> {
        let lease_id = self.lease_id.get().ok_or_else(|| "executor_not_bound".to_owned())?;
        call.validate(true, &RepairToolVerb::ALL).map_err(str::to_owned)?;
        let mut argv = ssh_argv(&self.dest, &self.key_path, &self.known_hosts, &["line3", lease_id, call.verb.code()])?;
        if let Some(target) = &call.target {
            if target.starts_with('-') || target.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err("invalid_target".to_owned());
            }
            argv.push(target.clone());
        }
        Ok(argv)
    }
}

impl ConfinedToolExecutor for SshForcedCommandToolExecutor {
    fn bind_lease(&self, lease_id: &str) -> Result<(), &'static str> {
        bind_once(&self.lease_id, lease_id)
    }

    fn execute(&self, call: &QuarantineToolCall) -> QuarantineToolResult {
        // Bound once to the lease it serves; an undo names only that lease's handles.
        let Some(lease_id) = self.lease_id.get() else { return QuarantineToolResult::new(false, "executor_not_bound", "", None) };
        if call.verb == RepairToolVerb::ExactUndoRepair && !call.target.as_deref().is_some_and(|t| undo_id_of_lease(t, lease_id)) {
            return QuarantineToolResult::new(false, "undo_snapshot_other_lease", "", None);
        }
        let argv = match self.argv_for(call) {
            Ok(a) => a,
            Err(code) => return QuarantineToolResult::new(false, &code, "", None),
        };
        let (ok, out) = match run_bounded(&self.ssh_program, &argv, self.timeout) {
            Ok(r) => r,
            Err(code) => return QuarantineToolResult::new(false, &code, "", None),
        };
        let text = String::from_utf8_lossy(&out);
        match serde_json::from_str::<HelperAnswer>(text.trim()) {
            Ok(a) => {
                let undo = a.undo_snapshot_id.filter(|id| undo_id_of_lease(id, lease_id));
                QuarantineToolResult::new(a.ok && ok, &a.code, &a.output, undo)
            }
            Err(_) => QuarantineToolResult::new(false, if ok { "helper_answer_invalid" } else { "helper_failed" }, &text, None),
        }
    }
}
