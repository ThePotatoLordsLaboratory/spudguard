//! Offline adapter. Spud-store owns every regular-file open, including the
//! lifetime of the private staging inode. Only the admission gateway can write.

use super::{INVALID, LIMIT, MAX_BYTES, MAX_FILE_BYTES, Receipt, Request, counts, seal, verify};
use nix::libc::{O_CLOEXEC, O_DIRECTORY, O_NOFOLLOW};
use spud_proto::{Rejected, Sha256Hex, Value, digest::sha256_hex, map_of, types::ReceiptId};
use spud_store::fs::{self as store, LeasedFile, ModeRule::ExactlyOwnerRw, ReaderDirectory, inode_of, perm_bits};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

const DIRECTORY: Rejected = Rejected::new("evidence_directory_refused");
const SOURCE: Rejected = Rejected::new("evidence_source_refused");
const OUTPUT: Rejected = Rejected::new("evidence_output_refused");
const FORMAT: Rejected = Rejected::new("evidence_snapshot_format");

/// From installed configuration, never verbatim paths from a proposal.
/// Use disjoint 0700 directories, a stopped, exclusive snapshot (including
/// any staged proc samples) and private executor-owned output storage.
#[derive(Clone, Copy)]
pub struct Paths<'a> {
    pub source_root: &'a Path,
    pub evidence_dir: &'a Path,
}

fn canonical(path: &Path) -> bool {
    let raw = path.as_os_str().as_encoded_bytes();
    raw.len() <= 4096
        && raw
            .strip_prefix(b"/")
            .is_some_and(|tail| tail.split(|b| *b == b'/').all(|s| !matches!(s, b"" | b"." | b"..") && !s.contains(&0)))
}

fn pinned(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/.", dir.as_raw_fd()))
}

fn output(request: &Request, paths: Paths<'_>) -> Result<File, Rejected> {
    request.digest()?;
    if !canonical(paths.source_root)
        || !canonical(paths.evidence_dir)
        || paths.source_root.starts_with(paths.evidence_dir)
        || paths.evidence_dir.starts_with(paths.source_root)
    {
        return Err(DIRECTORY);
    }
    // Walk from / by descriptor, not lstat followed by a second absolute open.
    let directory = |path: &Path| {
        OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            .open(path)
            .map_err(|_| DIRECTORY)
    };
    let mut dir = directory(Path::new("/"))?;
    for component in paths.evidence_dir.components().skip(1) {
        let Component::Normal(name) = component else { return Err(DIRECTORY) };
        dir = directory(&pinned(&dir).join(name))?;
        if inode_of(&dir.metadata().map_err(|_| DIRECTORY)?) == request.source {
            return Err(DIRECTORY);
        }
    }
    let m = store::check_private_dir(&pinned(&dir)).map_err(|_| DIRECTORY)?;
    if inode_of(&m) != request.destination || perm_bits(&m) != 0o700 {
        return Err(DIRECTORY);
    }
    Ok(dir)
}

fn inspect(request: &Request, paths: Paths<'_>) -> Result<Vec<(LeasedFile, Metadata)>, Rejected> {
    let root = ReaderDirectory::open_without_links(paths.source_root).map_err(|_| DIRECTORY)?;
    let m = root.metadata().map_err(|_| DIRECTORY)?;
    if inode_of(&m) != request.source || m.uid() != store::current_uid() || perm_bits(&m) != 0o700 {
        return Err(DIRECTORY);
    }
    let mut files = Vec::with_capacity(request.files.len());
    let mut remaining = MAX_BYTES as u64;
    for name in &request.files {
        // Descriptor-relative, no symlinks even in intermediate components.
        let f = root.member(Path::new(name)).map_err(|_| SOURCE)?;
        let m = f.metadata().map_err(|_| SOURCE)?;
        if !m.is_file() || m.nlink() != 1 || m.dev() != request.source.0 {
            return Err(SOURCE);
        }
        if m.len() > MAX_FILE_BYTES as u64 {
            return Err(LIMIT);
        }
        remaining = remaining.checked_sub(m.len()).ok_or(LIMIT)?;
        files.push((f, m));
    }
    Ok(files)
}

fn unchanged(a: &Metadata, b: &Metadata) -> bool {
    inode_of(a) == inode_of(b)
        && a.len() == b.len()
        && a.nlink() == b.nlink()
        && (a.ctime(), a.ctime_nsec()) == (b.ctime(), b.ctime_nsec())
        && (a.mtime(), a.mtime_nsec()) == (b.mtime(), b.mtime_nsec())
}

/// Check scope, descriptors, ownership and all byte budgets without reading
/// content, creating state, consuming a nonce or reporting a sealed result.
pub fn dry_run(request: &Request, paths: Paths<'_>) -> Result<(), Rejected> {
    output(request, paths)?;
    inspect(request, paths)?;
    Ok(())
}

fn decimal(token: &str) -> Result<u64, Rejected> {
    if !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FORMAT);
    }
    token.parse().map_err(|_| FORMAT)
}

fn summarize(path: &str, raw: &[u8]) -> Result<(u64, u64), Rejected> {
    let text = std::str::from_utf8(raw).map_err(|_| FORMAT)?;
    match path {
        "proc/loadavg" => {
            let (running, tasks) =
                text.split_ascii_whitespace().nth(3).and_then(|pair| pair.split_once('/')).ok_or(FORMAT)?;
            Ok((decimal(running)?, decimal(tasks)?))
        }
        "proc/stat" => {
            let counter = |prefix: &str| {
                let mut values = text.lines().filter_map(|l| l.strip_prefix(prefix));
                let v = decimal(values.next().ok_or(FORMAT)?.trim_ascii())?;
                if values.next().is_some() {
                    return Err(FORMAT);
                }
                Ok(v)
            };
            Ok((counter("procs_running ")?, counter("procs_blocked ")?))
        }
        "proc/net/tcp" | "proc/net/tcp6" | "proc/net/udp" | "proc/net/udp6" => {
            let mut lines = text.lines();
            if lines.next().and_then(|l| l.split_ascii_whitespace().nth(3)) != Some("st") {
                return Err(FORMAT);
            }
            let wanted = if path.starts_with("proc/net/tcp") { "0A" } else { "07" };
            let (mut matching, mut total) = (0, 0);
            for line in lines {
                let state = line.split_ascii_whitespace().nth(3).ok_or(FORMAT)?;
                if state.len() != 2 || !state.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(FORMAT);
                }
                matching += u64::from(state.eq_ignore_ascii_case(wanted));
                total += 1;
            }
            Ok((matching, total))
        }
        _ => Err(FORMAT),
    }
}

fn snapshot(path: &str, (mut file, m): (LeasedFile, Metadata)) -> Result<(Value, Metadata), Rejected> {
    // Length and the sum over all descriptors have already been checked.
    // Read exactly that many bytes. Reject a file which grew or shrank.
    let mut raw = Zeroizing::new(vec![0; usize::try_from(m.len()).map_err(|_| LIMIT)?]);
    file.read_exact(&mut raw).map_err(|_| SOURCE)?;
    if !unchanged(&m, &file.metadata().map_err(|_| SOURCE)?) {
        return Err(SOURCE);
    }
    let mut fields = map_of([
        ("path", Value::from(path)),
        ("file_sha256", sha256_hex(&raw).as_str().into()),
        ("bytes", m.len().into()),
        ("mode", perm_bits(&m).into()),
        ("uid", m.uid().into()),
        ("gid", m.gid().into()),
        ("mtime", m.mtime().into()),
    ]);
    if let Some((first, second)) = counts(path) {
        let (a, b) = summarize(path, &raw)?;
        fields.insert(first.to_owned(), a.into());
        fields.insert(second.to_owned(), b.into());
    }
    Ok((Value::Object(fields), m))
}

fn filename(approval: &Sha256Hex) -> String {
    format!("collect-{approval}.json")
}

/// Verify the original result against a receipt hash retained separately by
/// the executor. This never opens the source or consumes an approval.
pub fn read_receipt(
    request: &Request,
    paths: Paths<'_>,
    approval_digest: &Sha256Hex,
    receipt_digest: &Sha256Hex,
) -> Result<Receipt, Rejected> {
    let dir = output(request, paths)?;
    let path = pinned(&dir).join(filename(approval_digest));
    let bytes = store::read_private_file_bounded(&path, MAX_BYTES as u64, ExactlyOwnerRw).map_err(|_| OUTPUT)?;
    verify(request, approval_digest, receipt_digest, &bytes)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn publish(dir: &File, stage: &str, name: &str) -> Result<(), Rejected> {
    use nix::fcntl::{RenameFlags, renameat2};
    renameat2(dir, stage, dir, name, RenameFlags::RENAME_NOREPLACE).map_err(|_| OUTPUT)
}

// No check-then-replace fallback on unsupported platforms.
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn publish(_: &File, _: &str, _: &str) -> Result<(), Rejected> {
    Err(OUTPUT)
}

/// The gateway supplies a fresh trusted time only while the same admitted
/// manifest, qualified installation and active containment are still valid.
pub(crate) fn collect(
    request: &Request,
    paths: Paths<'_>,
    approval_digest: &Sha256Hex,
    mut fresh: impl FnMut() -> Result<i64, Rejected>,
) -> Result<Receipt, Rejected> {
    let started = fresh()?;
    let dir = output(request, paths)?;
    if approval_digest.is_zero() {
        return Err(INVALID);
    }
    // Only a fresh nonce may enter this writer. A preexisting result cannot
    // be trusted as the product of this admission, even if self-consistent.
    match fs::symlink_metadata(pinned(&dir).join(filename(approval_digest))) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(OUTPUT),
    }
    let files = inspect(request, paths)?;
    let mut data = Vec::with_capacity(files.len());
    let mut observations = Vec::with_capacity(files.len());
    for (path, file) in request.files.iter().zip(files) {
        let (v, m) = snapshot(path, file)?;
        data.push(v);
        observations.push(m);
    }
    let at = fresh()?;
    if at < started {
        return Err(Rejected::new("evidence_time_regressed"));
    }
    let (bytes, receipt) = seal(request, approval_digest, at, ReceiptId::new_v4(), data)?;
    // Keep the original directory pinned even if an ancestor is swapped.
    let stage = format!(".collect-{}.pending", receipt.receipt_id);
    let temp = pinned(&dir).join(&stage);
    let mut file = store::create_new_leased(&temp).map_err(|_| OUTPUT)?;
    let identity = inode_of(&file.metadata().map_err(|_| OUTPUT)?);
    let staged = || {
        let m = store::check_private_file(&temp, ExactlyOwnerRw).map_err(|_| OUTPUT)?;
        if inode_of(&m) != identity {
            return Err(OUTPUT);
        }
        Ok(m)
    };
    let result = (|| {
        file.write_all(&bytes).and_then(|()| file.sync_all()).map_err(|_| OUTPUT)?;
        if fresh()? < at {
            return Err(Rejected::new("evidence_time_regressed"));
        }
        let verified = staged()?;
        if verified.len() != bytes.len() as u64
            || store::read_private_file_bounded(&temp, MAX_BYTES as u64, ExactlyOwnerRw).map_err(|_| OUTPUT)? != bytes
        {
            return Err(OUTPUT);
        }
        // Re-reading the staged bundle can cross the lease boundary.
        if fresh()? < at {
            return Err(Rejected::new("evidence_time_regressed"));
        }
        // The admission callback can block. Re-open all names from their
        // configured roots after it returns, including the destination.
        output(request, paths)?;
        let current = inspect(request, paths)?;
        if current.iter().zip(&observations).any(|((_, m), old)| !unchanged(m, old)) {
            return Err(SOURCE);
        }
        if !unchanged(&verified, &staged()?) {
            return Err(OUTPUT);
        }
        publish(&dir, &stage, &filename(approval_digest))?;
        dir.sync_all().map_err(|_| OUTPUT)?;
        let saved = read_receipt(request, paths, approval_digest, &receipt.digest().map_err(|_| INVALID)?)?;
        if saved != receipt {
            return Err(OUTPUT);
        }
        fresh()?;
        Ok(saved)
    })();
    if result.is_err() && staged().is_ok() {
        fs::remove_file(&temp).and_then(|()| dir.sync_all()).map_err(|_| OUTPUT)?;
    }
    result
}
