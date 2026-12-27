//! Bounded cross-user `/proc/<pid>/exe` fileless execution reader for `spud-rootwatch` and
//! `spud-agent` (`proc_watch`).
//!
//! Keeps `spud-agent.service` strictly isolated under `ProtectProc=invisible` by letting the
//! zero-network, read-only oneshot `spud-rootwatch` binary scan `/proc/<pid>/exe` (`read_link`
//! only — never `/proc/<pid>/environ`, `cmdline`, or `mem`) and publish a compact, SHA-256-sealed
//! ASCII state file (`/run/spud-rootwatch/proc.v1`, `0640 root:spudguard-agent`, `<= 64 KiB`).
//!
//! Uses only the Rust standard library, `sha2`, and `nix` so `spud-rootwatch` never links the
//! sensor's network, storage, or configuration code.
#![forbid(unsafe_code)]

use nix::fcntl::OFlag;
use sha2::{Digest, Sha256};
use std::collections::BinaryHeap;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// First line of `proc.v1`.
pub const PROC_MAGIC: &str = "spud-rootwatch-proc 1";
/// Sibling filename written inside `/run/spud-rootwatch`.
pub const PROC_FILE_NAME: &str = "proc.v1";
/// Maximum serialized `proc.v1` size (`64 KiB`).
pub const MAX_PROC_FILE_BYTES: usize = 64 * 1024;
/// Maximum PID directories inspected per oneshot sweep.
pub const MAX_PROC_PIDS: usize = 2_048;
/// Maximum suspicious findings serialized per sweep.
pub const MAX_PROC_FINDINGS: usize = 128;
/// Maximum line length accepted by the parser.
const MAX_LINE: usize = 1_024;
/// Maximum bytes read from `/proc/<pid>/comm`.
const MAX_COMM_BYTES: u64 = 64;
/// Maximum bytes read from `/proc/<pid>/status`.
const MAX_STATUS_BYTES: u64 = 4 * 1024;
/// Maximum sanitized `exe` length retained in a finding.
const MAX_EXE_BYTES: usize = 256;

/// File identity tuple used to skip re-reading an unchanged `proc.v1`.
pub type FileIdent = (u64, u64, u64, i64, i64);

/// One suspicious process executable observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcFinding {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub uid: Option<u32>,
    pub kind: &'static str,
    pub comm: Option<String>,
    pub exe: String,
}

/// Complete bounded snapshot produced by one `spud-rootwatch` `/proc` pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcState {
    pub written_ms: i64,
    pub run_us: u64,
    pub scanned: u32,
    pub unreadable: u32,
    pub omitted: u32,
    pub findings: Vec<ProcFinding>,
}

/// Classify a `/proc/<pid>/exe` target string into a closed fileless/suspicious kind.
pub fn classify_exe(target: &str) -> Option<&'static str> {
    if target.starts_with("/memfd:") || target.starts_with("memfd:") {
        return Some("proc_memfd_exec");
    }
    if target.ends_with(" (deleted)") {
        return Some("proc_deleted_exe");
    }
    if target.starts_with("/dev/shm/") || target.starts_with("/tmp/") || target.starts_with("/var/tmp/") {
        return Some("proc_tmp_exec");
    }
    None
}

fn parse_kind(raw: &str) -> Option<&'static str> {
    match raw {
        "proc_memfd_exec" => Some("proc_memfd_exec"),
        "proc_deleted_exe" => Some("proc_deleted_exe"),
        "proc_tmp_exec" => Some("proc_tmp_exec"),
        _ => None,
    }
}

fn sanitize_ascii(raw: &str, max_len: usize) -> String {
    raw.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).take(max_len).collect()
}

fn encode_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        let safe = b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'_' | b'-' | b'+' | b',' | b':' | b'=' | b'@' | b'~' | b'/');
        if safe {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn decode_token(encoded: &str, max_bytes: usize) -> Option<String> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(max_bytes));
    let mut i = 0usize;
    while i < bytes.len() {
        let b = *bytes.get(i)?;
        if b == b'%' {
            let hi = *bytes.get(i.checked_add(1)?)?;
            let lo = *bytes.get(i.checked_add(2)?)?;
            let h = from_hex_digit(hi)?;
            let l = from_hex_digit(lo)?;
            out.push((h << 4) | l);
            i = i.checked_add(3)?;
        } else if b.is_ascii_graphic() {
            out.push(b);
            i = i.checked_add(1)?;
        } else {
            return None;
        }
        if out.len() > max_bytes {
            return None;
        }
    }
    String::from_utf8(out).ok()
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

fn open_regular_nofollow(path: &Path) -> Option<File> {
    let flags = (OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY | OFlag::O_CLOEXEC).bits();
    let file = OpenOptions::new().read(true).custom_flags(flags).open(path).ok()?;
    file.metadata().ok().is_some_and(|m| m.is_file()).then_some(file)
}

fn read_bounded(path: &Path, max_bytes: u64) -> Option<(Vec<u8>, bool)> {
    let f = open_regular_nofollow(path)?;
    let mut buf = Vec::new();
    let cap = max_bytes.saturating_add(1);
    let _ = f.take(cap).read_to_end(&mut buf).ok()?;
    let complete = (buf.len() as u64) <= max_bytes;
    if !complete {
        buf.truncate(usize::try_from(max_bytes).unwrap_or(0));
    }
    Some((buf, complete))
}

fn parse_status_ids(raw: &[u8], complete: bool) -> (Option<u32>, Option<u32>) {
    let scan = if complete {
        raw
    } else {
        let Some(last_nl) = raw.iter().rposition(|&b| b == b'\n') else {
            return (None, None);
        };
        let Some(slice) = raw.get(..=last_nl) else {
            return (None, None);
        };
        slice
    };
    let mut uid = None;
    let mut ppid = None;
    for line in scan.split(|&b| b == b'\n') {
        if uid.is_none()
            && let Some(rest) = line.strip_prefix(b"Uid:")
            && let Some(tok) = rest.split(|b| b.is_ascii_whitespace()).find(|s| !s.is_empty())
        {
            uid = std::str::from_utf8(tok).ok().and_then(|s| s.parse::<u32>().ok());
        }
        if ppid.is_none()
            && let Some(rest) = line.strip_prefix(b"PPid:")
            && let Some(tok) = rest.split(|b| b.is_ascii_whitespace()).find(|s| !s.is_empty())
        {
            ppid = std::str::from_utf8(tok).ok().and_then(|s| s.parse::<u32>().ok());
        }
        if uid.is_some() && ppid.is_some() {
            break;
        }
    }
    (uid, ppid)
}

fn pid_identity_matches(pid_dir: &Path, dev: u64, ino: u64, expected_exe: &Path) -> bool {
    let Ok(m) = std::fs::symlink_metadata(pid_dir) else {
        return false;
    };
    if !m.is_dir() || m.file_type().is_symlink() || m.dev() != dev || m.ino() != ino {
        return false;
    }
    std::fs::read_link(pid_dir.join("exe")).ok().is_some_and(|p| p == expected_exe)
}

/// Perform one bounded `/proc/<pid>/exe` scan. Never reads `environ`, `cmdline`, or `mem`.
pub fn scan_proc(proc_root: &Path, written_ms: i64, max_pids: usize) -> ProcState {
    let started = Instant::now();
    let cap = max_pids.clamp(1, MAX_PROC_PIDS);
    let mut heap: BinaryHeap<u32> = BinaryHeap::new();
    let mut omitted = 0u32;

    if let Ok(rd) = std::fs::read_dir(proc_root) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(pid) = s.parse::<u32>() else { continue };
            if heap.len() < cap {
                heap.push(pid);
            } else if heap.peek().is_some_and(|&max_kept| pid < max_kept) {
                let _ = heap.pop();
                heap.push(pid);
                omitted = omitted.saturating_add(1);
            } else {
                omitted = omitted.saturating_add(1);
            }
        }
    }

    let pids = heap.into_sorted_vec();
    let mut scanned = 0u32;
    let mut unreadable = 0u32;
    let mut findings = Vec::new();

    for pid in pids {
        let pid_dir = proc_root.join(pid.to_string());
        let Ok(dir_meta) = std::fs::symlink_metadata(&pid_dir) else {
            continue;
        };
        if !dir_meta.is_dir() || dir_meta.file_type().is_symlink() {
            continue;
        }
        let dev = dir_meta.dev();
        let ino = dir_meta.ino();
        let target_path: PathBuf = match std::fs::read_link(pid_dir.join("exe")) {
            Ok(p) => p,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                unreadable = unreadable.saturating_add(1);
                continue;
            }
            Err(_) => continue,
        };
        scanned = scanned.saturating_add(1);
        let target_lossy = target_path.to_string_lossy();
        let Some(kind) = classify_exe(target_lossy.as_ref()) else {
            continue;
        };
        if findings.len() >= MAX_PROC_FINDINGS {
            omitted = omitted.saturating_add(1);
            continue;
        }
        let comm = read_bounded(&pid_dir.join("comm"), MAX_COMM_BYTES).and_then(|(bytes, _)| {
            let s =
                sanitize_ascii(String::from_utf8_lossy(&bytes).trim(), usize::try_from(MAX_COMM_BYTES).unwrap_or(64));
            (!s.is_empty()).then_some(s)
        });
        let (uid, ppid) = read_bounded(&pid_dir.join("status"), MAX_STATUS_BYTES)
            .map_or((None, None), |(bytes, complete)| parse_status_ids(&bytes, complete));
        if !pid_identity_matches(&pid_dir, dev, ino, &target_path) {
            continue;
        }
        findings.push(ProcFinding {
            pid,
            ppid,
            uid,
            kind,
            comm,
            exe: sanitize_ascii(target_lossy.as_ref(), MAX_EXE_BYTES),
        });
    }

    let run_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    ProcState { written_ms, run_us, scanned, unreadable, omitted, findings }
}

/// Serialize `state` into the SHA-256-sealed `proc.v1` ASCII wire format (`<= MAX_PROC_FILE_BYTES`).
pub fn encode(state: &ProcState) -> Vec<u8> {
    let mut kept_lines: Vec<String> = Vec::with_capacity(state.findings.len().min(MAX_PROC_FINDINGS));
    let mut omitted = state.omitted;
    // Reserve room for header, summary, and closing `end <64-hex>\n` line.
    const RESERVE: usize = 256;
    let budget = MAX_PROC_FILE_BYTES.saturating_sub(RESERVE);
    let mut used = 0usize;

    for f in &state.findings {
        if kept_lines.len() >= MAX_PROC_FINDINGS {
            omitted = omitted.saturating_add(1);
            continue;
        }
        let ppid = f.ppid.map_or_else(|| "-".to_owned(), |v| v.to_string());
        let uid = f.uid.map_or_else(|| "-".to_owned(), |v| v.to_string());
        let comm = f.comm.as_deref().filter(|s| !s.is_empty()).map_or_else(|| "-".to_owned(), encode_token);
        let exe = encode_token(&sanitize_ascii(&f.exe, MAX_EXE_BYTES));
        let line = format!("f {} {} {} {} {} {}\n", f.pid, ppid, uid, f.kind, comm, exe);
        if line.len() > MAX_LINE || used.saturating_add(line.len()) > budget {
            omitted = omitted.saturating_add(1);
            continue;
        }
        used = used.saturating_add(line.len());
        kept_lines.push(line);
    }

    let mut out = String::with_capacity(used.saturating_add(RESERVE));
    let _ = writeln!(out, "{PROC_MAGIC}");
    let _ = writeln!(out, "t {} {}", state.written_ms, state.run_us);
    let _ = writeln!(out, "s {} {} {} {}", state.scanned, state.unreadable, omitted, kept_lines.len());
    for line in kept_lines {
        out.push_str(&line);
    }
    let digest = hex_lower(&Sha256::digest(out.as_bytes()));
    let _ = writeln!(out, "end {digest}");
    out.into_bytes()
}

/// Strictly parse and SHA-256-verify a `proc.v1` state file.
pub fn parse(bytes: &[u8]) -> Result<ProcState, &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_PROC_FILE_BYTES {
        return Err("proc_state_size");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "proc_state_utf8")?;
    let end_pos = text.rfind("\nend ").ok_or("proc_state_end")?;
    let body_end = end_pos.checked_add(1).ok_or("proc_state_end")?;
    let body = text.get(..body_end).ok_or("proc_state_end")?;
    let end_line = text.get(body_end..).ok_or("proc_state_end")?;
    let expected_hex = end_line.strip_prefix("end ").and_then(|s| s.strip_suffix('\n')).ok_or("proc_state_end")?;
    if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("proc_state_digest_fmt");
    }
    let actual_hex = hex_lower(&Sha256::digest(body.as_bytes()));
    if actual_hex != expected_hex {
        return Err("proc_state_digest_mismatch");
    }

    let mut lines = body.lines();
    let magic = lines.next().ok_or("proc_state_magic")?;
    if magic != PROC_MAGIC {
        return Err("proc_state_magic");
    }
    let t_line = lines.next().ok_or("proc_state_time")?;
    if t_line.len() > MAX_LINE {
        return Err("proc_state_line");
    }
    let mut t_parts = t_line.split(' ');
    if t_parts.next() != Some("t") {
        return Err("proc_state_time");
    }
    let written_ms: i64 = t_parts.next().and_then(|s| s.parse().ok()).ok_or("proc_state_time")?;
    let run_us: u64 = t_parts.next().and_then(|s| s.parse().ok()).ok_or("proc_state_time")?;
    if t_parts.next().is_some() {
        return Err("proc_state_time");
    }

    let s_line = lines.next().ok_or("proc_state_summary")?;
    if s_line.len() > MAX_LINE {
        return Err("proc_state_line");
    }
    let mut s_parts = s_line.split(' ');
    if s_parts.next() != Some("s") {
        return Err("proc_state_summary");
    }
    let scanned: u32 = s_parts.next().and_then(|s| s.parse().ok()).ok_or("proc_state_summary")?;
    let unreadable: u32 = s_parts.next().and_then(|s| s.parse().ok()).ok_or("proc_state_summary")?;
    let omitted: u32 = s_parts.next().and_then(|s| s.parse().ok()).ok_or("proc_state_summary")?;
    let expected_findings: usize = s_parts.next().and_then(|s| s.parse().ok()).ok_or("proc_state_summary")?;
    if s_parts.next().is_some() || expected_findings > MAX_PROC_FINDINGS {
        return Err("proc_state_summary");
    }

    let mut findings = Vec::with_capacity(expected_findings);
    for line in lines {
        if line.len() > MAX_LINE || findings.len() >= MAX_PROC_FINDINGS {
            return Err("proc_state_finding_bound");
        }
        let mut parts = line.split(' ');
        if parts.next() != Some("f") {
            return Err("proc_state_finding");
        }
        let pid: u32 = parts.next().and_then(|s| s.parse().ok()).ok_or("proc_state_finding")?;
        let ppid = match parts.next().ok_or("proc_state_finding")? {
            "-" => None,
            v => Some(v.parse::<u32>().map_err(|_| "proc_state_finding")?),
        };
        let uid = match parts.next().ok_or("proc_state_finding")? {
            "-" => None,
            v => Some(v.parse::<u32>().map_err(|_| "proc_state_finding")?),
        };
        let kind = parse_kind(parts.next().ok_or("proc_state_finding")?).ok_or("proc_state_kind")?;
        let comm = match parts.next().ok_or("proc_state_finding")? {
            "-" => None,
            v => Some(decode_token(v, usize::try_from(MAX_COMM_BYTES).unwrap_or(64)).ok_or("proc_state_comm")?),
        };
        let exe = decode_token(parts.next().ok_or("proc_state_finding")?, MAX_EXE_BYTES).ok_or("proc_state_exe")?;
        if parts.next().is_some() || exe.is_empty() {
            return Err("proc_state_finding");
        }
        findings.push(ProcFinding { pid, ppid, uid, kind, comm, exe });
    }
    if findings.len() != expected_findings {
        return Err("proc_state_count_mismatch");
    }
    Ok(ProcState { written_ms, run_us, scanned, unreadable, omitted, findings })
}

/// Atomically write `proc.v1` inside `out_dir` (`0640`, `O_EXCL | O_NOFOLLOW | O_CLOEXEC`).
pub fn write_proc_state(out_dir: &Path, state: &ProcState, owner: u32) -> Result<(), &'static str> {
    let m = std::fs::symlink_metadata(out_dir).map_err(|_| "proc_out_dir_missing")?;
    if !m.is_dir() || m.file_type().is_symlink() || m.uid() != owner || m.mode() & 0o022 != 0 {
        return Err("proc_out_dir_unsafe");
    }
    let bytes = encode(state);
    if bytes.len() > MAX_PROC_FILE_BYTES {
        return Err("proc_state_too_large");
    }
    let tmp = out_dir.join(format!("{PROC_FILE_NAME}.tmp"));
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err("proc_tmp_remove"),
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC).bits())
        .open(&tmp)
        .map_err(|_| "proc_tmp_create")?;
    f.write_all(&bytes).map_err(|_| "proc_write")?;
    f.sync_all().map_err(|_| "proc_sync")?;
    drop(f);
    std::fs::rename(&tmp, out_dir.join(PROC_FILE_NAME)).map_err(|_| "proc_rename")?;
    File::open(out_dir).and_then(|d| d.sync_all()).map_err(|_| "proc_dir_sync")?;
    Ok(())
}

/// Run one scan of `proc_root` and publish `out_dir/proc.v1` atomically.
pub fn scan_and_write(
    out_dir: &Path,
    proc_root: &Path,
    written_ms: i64,
    owner: u32,
) -> Result<ProcState, &'static str> {
    let state = scan_proc(proc_root, written_ms, MAX_PROC_PIDS);
    write_proc_state(out_dir, &state, owner)?;
    Ok(state)
}

/// Stat-only custody & identity check for `dir/proc.v1` so unchanged files need no read.
pub fn stat_trusted_proc(dir: &Path, owner: u32) -> Result<Option<FileIdent>, &'static str> {
    let dm = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("proc_dir_stat"),
    };
    if !dm.is_dir() || dm.file_type().is_symlink() || dm.uid() != owner || dm.mode() & 0o022 != 0 {
        return Err("proc_dir_unsafe");
    }
    let fm = match std::fs::symlink_metadata(dir.join(PROC_FILE_NAME)) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("proc_file_stat"),
    };
    if !fm.is_file() || fm.file_type().is_symlink() || fm.uid() != owner || fm.mode() & 0o022 != 0 || fm.nlink() != 1 {
        return Err("proc_file_unsafe");
    }
    if fm.size() as usize > MAX_PROC_FILE_BYTES {
        return Err("proc_file_oversize");
    }
    Ok(Some((fm.dev(), fm.ino(), fm.size(), fm.mtime_nsec(), fm.ctime_nsec())))
}

/// Strictly verify custody, read, and parse `dir/proc.v1`.
pub fn read_trusted_proc(dir: &Path, owner: u32) -> Result<Option<(ProcState, FileIdent)>, &'static str> {
    let Some(before) = stat_trusted_proc(dir, owner)? else {
        return Ok(None);
    };
    let path = dir.join(PROC_FILE_NAME);
    let flags = (OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY | OFlag::O_CLOEXEC).bits();
    let f = OpenOptions::new().read(true).custom_flags(flags).open(&path).map_err(|_| "proc_file_open")?;
    let fm = f.metadata().map_err(|_| "proc_file_fstat")?;
    if !fm.is_file() || fm.uid() != owner || fm.mode() & 0o022 != 0 || fm.nlink() != 1 {
        return Err("proc_file_unsafe");
    }
    if (fm.dev(), fm.ino()) != (before.0, before.1) {
        return Err("proc_file_changed");
    }
    let mut buf = Vec::new();
    let max_u64 = u64::try_from(MAX_PROC_FILE_BYTES).unwrap_or(65_536);
    f.take(max_u64.saturating_add(1)).read_to_end(&mut buf).map_err(|_| "proc_file_read")?;
    if buf.len() > MAX_PROC_FILE_BYTES {
        return Err("proc_file_oversize");
    }
    let state = parse(&buf)?;
    let ident = (fm.dev(), fm.ino(), fm.size(), fm.mtime_nsec(), fm.ctime_nsec());
    Ok(Some((state, ident)))
}

/// Bounded one-line summary for `spud-rootwatch` logs (counts only, never paths or names).
pub fn summary(state: &ProcState) -> String {
    format!(
        "spud-rootwatch-proc: scanned={} unreadable={} findings={} omitted={} run_us={}",
        state.scanned,
        state.unreadable,
        state.findings.len(),
        state.omitted,
        state.run_us
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn make_pid(proc_root: &Path, pid: u32, exe: &str, comm: &str, uid: u32, ppid: u32) {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        symlink(exe, dir.join("exe")).unwrap();
        std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        std::fs::write(dir.join("status"), format!("Name:\t{comm}\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"))
            .unwrap();
    }

    #[test]
    fn scans_fileless_deleted_and_tmp_exes_and_roundtrips_with_digest() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o750)).tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        let out_dir = dir.path().join("run");
        std::fs::create_dir_all(&proc_root).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::set_permissions(&out_dir, std::fs::Permissions::from_mode(0o750)).unwrap();

        make_pid(&proc_root, 100, "/usr/bin/sshd", "sshd", 0, 1);
        make_pid(&proc_root, 200, "/memfd:payload (deleted)", "kworker", 0, 1);
        make_pid(&proc_root, 300, "/usr/local/bin/worker (deleted)", "worker", 1000, 100);
        make_pid(&proc_root, 400, "/dev/shm/dropper", "dropper", 33, 200);

        let uid = nix::unistd::geteuid().as_raw();
        let written = scan_and_write(&out_dir, &proc_root, 1_798_360_000_000, uid).unwrap();
        assert_eq!(written.scanned, 4);
        assert_eq!(written.unreadable, 0);
        assert_eq!(written.findings.len(), 3);
        assert_eq!(written.findings[0].kind, "proc_memfd_exec");
        assert_eq!(written.findings[0].uid, Some(0));
        assert_eq!(written.findings[1].kind, "proc_deleted_exe");
        assert_eq!(written.findings[1].ppid, Some(100));
        assert_eq!(written.findings[2].kind, "proc_tmp_exec");
        assert_eq!(written.findings[2].uid, Some(33));

        let (parsed, _ident) = read_trusted_proc(&out_dir, uid).unwrap().unwrap();
        assert_eq!(parsed, written);

        // Tampering with a single byte must fail SHA-256 verification.
        let mut raw = std::fs::read(out_dir.join(PROC_FILE_NAME)).unwrap();
        raw[0] = b'X';
        assert_eq!(parse(&raw).unwrap_err(), "proc_state_digest_mismatch");
    }

    #[test]
    fn refuses_group_writable_dir_or_file() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o750)).tempdir().unwrap();
        let out_dir = dir.path().join("run");
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::set_permissions(&out_dir, std::fs::Permissions::from_mode(0o770)).unwrap();

        let uid = nix::unistd::geteuid().as_raw();
        let st =
            ProcState { written_ms: 1_000, run_us: 10, scanned: 0, unreadable: 0, omitted: 0, findings: Vec::new() };
        assert_eq!(write_proc_state(&out_dir, &st, uid).unwrap_err(), "proc_out_dir_unsafe");
        assert_eq!(read_trusted_proc(&out_dir, uid).unwrap_err(), "proc_dir_unsafe");
    }
}
