//! Whether two paths name the same file: by spelling, by resolved location, or by the file itself.
//!
//! Optional outputs (the conversation summary, the door-table file, the door alert file) and the
//! daily summary document must never replace, rotate over or set aside another input or output.
//! A spelling check alone misses a parent reached through a symbolic link, a hard link and a
//! rotation name. [`PathIdentity`] keeps three marks of one path:
//!
//! - the spelling as configured;
//! - the resolved location: the parent directory with every link resolved, plus the file name;
//! - the file's own identity (device and inode), when it exists: of the name itself and, when the
//!   name is a symbolic link, of what it points to.
//!
//! Two paths are the same when any mark matches. Check configured names at admission and
//! verify the private directory and file identity at mutation.

use std::path::{Path, PathBuf};
use crate::error::FlowError;
use crate::state_file::MAX_REJECTED_KEPT;

/// Directory entries looked at when pruning old copies.
const MAX_PRUNE_SCAN: usize = 10_000;

fn rejected_path(path: &Path, now_unix: u64) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".rejected.{now_unix}"));
    PathBuf::from(name)
}

/// The order of a set-aside copy named after `base`: `(secs, n)` for `<base>.rejected.<secs>[-<n>]`,
/// `(0, 0)` for an older build's `<base>.rejected`, `None` for any other name.
pub(crate) fn rejected_order(name: &str, base: &str) -> Option<(u64, u32)> {
    let rest = name.strip_prefix(base)?.strip_prefix(".rejected")?;
    if rest.is_empty() {
        return Some((0, 0));
    }
    let rest = rest.strip_prefix('.')?;
    let (secs, n) = match rest.split_once('-') {
        Some((secs, n)) => (secs, Some(n)),
        None => (rest, None),
    };
    let digits = |t: &str| !t.is_empty() && t.len() <= 20 && t.bytes().all(|b| b.is_ascii_digit());
    if !digits(secs) || !n.is_none_or(digits) {
        return None;
    }
    Some((secs.parse().ok()?, n.map_or(Some(0), |n| n.parse().ok())?))
}

/// Remove the oldest set-aside copies of `path` beyond [`MAX_REJECTED_KEPT`], never `keep`.
fn prune_rejected(path: &Path, keep: &Path) -> Result<(), crate::error::FlowError> {
    let refused = || FlowError::Output("state_quarantine_prune_failed");
    let base = path.file_name().and_then(|n| n.to_str()).ok_or_else(refused)?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    use std::os::unix::fs::MetadataExt;
    let parent = spud_store::fs::check_private_dir(dir).map_err(|_| refused())?;
    let entries = std::fs::read_dir(dir).map_err(|_| refused())?;
    let mut found: Vec<_> = entries
        .take(MAX_PRUNE_SCAN)
        .filter_map(|e| {
            let e = e.ok()?;
            let order = rejected_order(e.file_name().to_str()?, base)?;
            let meta = std::fs::symlink_metadata(e.path()).ok()?;
            if !(meta.is_file() || meta.is_symlink()) || meta.nlink() != 1 || meta.uid() != parent.uid() {
                return None;
            }
            Some((order, e.path(), (meta.dev(), meta.ino())))
        })
        .filter(|(_, p, _)| p.as_path() != keep)
        .collect();
    found.sort();
    let extra = found.len().saturating_sub(MAX_REJECTED_KEPT.saturating_sub(1));
    for (_, old, identity) in found.into_iter().take(extra) {
        if !std::fs::symlink_metadata(&old).is_ok_and(|m| (m.dev(), m.ino()) == identity && m.nlink() == 1) {
            return Err(refused());
        }
        std::fs::remove_file(old).map_err(|_| refused())?;
    }
    Ok(())
}

/// Set a bad file aside without replacing an existing quarantine name. The
/// link step claims the destination atomically before the old name is removed.
pub(crate) fn quarantine_optional(path: &Path, now_unix: u64) -> Result<(), crate::error::FlowError> {
    use std::os::unix::fs::MetadataExt;
    let refused = FlowError::Output("state_quarantine_failed");
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(refused),
    };
    let dir = path.parent().ok_or(FlowError::Output("state_quarantine_failed"))?;
    let parent = spud_store::fs::check_private_dir(dir).map_err(|_| FlowError::Output("state_quarantine_failed"))?;
    if !(meta.is_file() || meta.is_symlink()) || meta.nlink() != 1 || meta.uid() != parent.uid() {
        return Err(refused);
    }
    let dest = rejected_path(path, now_unix);
    std::fs::hard_link(path, &dest).map_err(|_| FlowError::Output("state_quarantine_failed"))?;
    let same_entry = |m: std::fs::Metadata| (m.dev(), m.ino()) == (meta.dev(), meta.ino()) && m.nlink() == 2;
    if !std::fs::symlink_metadata(&dest).is_ok_and(same_entry)
        || !std::fs::symlink_metadata(path).is_ok_and(same_entry)
    {
        return Err(refused);
    }
    std::fs::remove_file(path).map_err(|_| FlowError::Output("state_quarantine_failed"))?;
    prune_rejected(path, &dest)
}



/// Same-second copies tried before a quarantine gives up (`<name>.rejected.<secs>-<n>`).
const MAX_SAME_SECOND: u32 = 100;

/// Set a refused private file aside as `<name>.rejected.<now_unix>` (`-1`, `-2`, … for more in
/// one second), then prune the oldest copies beyond [`MAX_REJECTED_KEPT`].
///
/// Nothing is moved unless the parent is a private directory of this account
/// ([`spud_store::fs::check_private_dir`]) and the entry is a regular file or a symbolic link (the
/// link itself, never its target) with one name, owned by the parent's owner. The destination is
/// claimed with `link(2)` (which never replaces an existing name), both names are re-checked to be
/// the same inode with two links, and only then is the old name removed. Pruning applies the same
/// owner, link-count and inode checks to every copy it removes. A missing file is not an error.
pub(crate) fn quarantine_private(path: &Path, now_unix: u64) -> Result<(), FlowError> {
    use std::os::unix::fs::MetadataExt;
    let refused = || FlowError::Output("state_quarantine_failed");
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).ok_or_else(refused)?;
    let parent = spud_store::fs::check_private_dir(dir).map_err(|_| refused())?;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(refused()),
    };
    if !(meta.is_file() || meta.is_symlink()) || meta.nlink() != 1 || meta.uid() != parent.uid() {
        return Err(refused());
    }
    let mut dest = None;
    for n in 0..MAX_SAME_SECOND {
        let candidate = {
            let mut name = path.as_os_str().to_os_string();
            if n == 0 {
                name.push(format!(".rejected.{now_unix}"));
            } else {
                name.push(format!(".rejected.{now_unix}-{n}"));
            }
            PathBuf::from(name)
        };
        match std::fs::hard_link(path, &candidate) {
            Ok(()) => {
                dest = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(refused()),
        }
    }
    let dest = dest.ok_or_else(refused)?;
    let same_entry = |m: std::fs::Metadata| (m.dev(), m.ino()) == (meta.dev(), meta.ino()) && m.nlink() == 2;
    if !std::fs::symlink_metadata(&dest).is_ok_and(same_entry) || !std::fs::symlink_metadata(path).is_ok_and(same_entry) {
        return Err(refused());
    }
    // The parent is still the private directory checked first.
    let again = spud_store::fs::check_private_dir(dir).map_err(|_| refused())?;
    if (again.dev(), again.ino()) != (parent.dev(), parent.ino()) {
        return Err(refused());
    }
    std::fs::remove_file(path).map_err(|_| refused())?;
    prune_rejected(path, &dest)
}

/// True when `state`, or any name its atomic writer or quarantine may create
/// (`.<name>.tmp-<pid>-<n>`, `<name>.rejected.<secs>[-<n>]`), names the same file as any of
/// `others`, or when `state` is itself a temporary or set-aside name of one of `others` written
/// atomically (`others_atomic`).
pub fn state_family_clashes(state: &Path, others: &[PathBuf], others_atomic: &[PathBuf]) -> bool {
    let family = OutputNames::new(state).atomic().quarantine();
    others.iter().any(|o| family.clash(&OutputNames::new(o)))
        || others_atomic.iter().any(|o| family.clash(&OutputNames::new(o).atomic()))
}

/// The marks of one path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathIdentity {
    spelled: PathBuf,
    resolved: Option<PathBuf>,
    file: Option<(u64, u64)>,
    target: Option<(u64, u64)>,
}

impl PathIdentity {
    /// Look at `path` now.
    pub fn of(path: &Path) -> Self {
        use std::os::unix::fs::MetadataExt;
        let resolved = match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => std::fs::canonicalize(parent).ok().map(|p| p.join(name)),
            _ => None,
        };
        let file = std::fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()));
        let target = std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
        PathIdentity { spelled: path.to_path_buf(), resolved, file, target }
    }

    /// True when both name the same file by any mark.
    pub fn same(&self, other: &PathIdentity) -> bool {
        let mine = [self.file, self.target];
        self.spelled == other.spelled
            || self.resolved.is_some() && self.resolved == other.resolved
            || [other.file, other.target].iter().flatten().any(|id| mine.contains(&Some(*id)))
    }
}

/// `<path>.<n>`: the name a rotation gives the `n`th older file.
pub fn rotated(path: &Path, n: usize) -> Option<PathBuf> {
    let mut name = path.file_name()?.to_os_string();
    name.push(format!(".{n}"));
    Some(path.with_file_name(name))
}

/// True when `candidate` names the same file as any of `others`.
pub fn clashes(candidate: &Path, others: &[PathBuf]) -> bool {
    let c = PathIdentity::of(candidate);
    others.iter().any(|o| c.same(&PathIdentity::of(o)))
}

/// A concrete name or the namespace of a generated file.
#[derive(Clone, Debug)]
pub(crate) enum PathName {
    Exact(PathBuf),
    Temporary(PathBuf),
    Quarantine(PathBuf),
}

impl PathName {
    fn path(&self) -> &Path {
        match self {
            Self::Exact(path) | Self::Temporary(path) | Self::Quarantine(path) => path,
        }
    }

    pub(crate) fn matches(&self, path: &Path) -> bool {
        let base = self.path();
        if let Self::Exact(base) = self {
            return PathIdentity::of(base).same(&PathIdentity::of(path));
        }
        if !same_parent(base, path) {
            return false;
        }
        let Some((name, base)) = path.file_name().zip(base.file_name()) else { return false };
        match self {
            Self::Exact(_) => false,
            Self::Quarantine(_) => name.to_str().zip(base.to_str()).is_some_and(
                |(name, base)| rejected_order(name, base).is_some(),
            ),
            Self::Temporary(_) => {
                use std::os::unix::ffi::OsStrExt;
                let mut prefix = vec![b'.'];
                prefix.extend_from_slice(base.as_bytes());
                prefix.extend_from_slice(b".tmp-");
                name.as_bytes().strip_prefix(prefix.as_slice()).is_some_and(|rest| {
                    let mut parts = rest.split(|b| *b == b'-');
                    let digits = |part: &[u8]| !part.is_empty() && part.iter().all(u8::is_ascii_digit);
                    parts.next().is_some_and(digits) && parts.next().is_some_and(digits) && parts.next().is_none()
                })
            }
        }
    }
}

fn same_parent(a: &Path, b: &Path) -> bool {
    let Some((a, b)) = a.parent().zip(b.parent()) else { return false };
    a == b || std::fs::canonicalize(a).ok().zip(std::fs::canonicalize(b).ok()).is_some_and(|(a, b)| a == b)
}

/// Every name assigned to one output owner.
pub(crate) struct OutputNames {
    active: PathBuf,
    pub(crate) paths: Vec<PathName>,
}

impl OutputNames {
    pub(crate) fn new(path: &Path) -> Self {
        Self { active: path.to_path_buf(), paths: vec![PathName::Exact(path.to_path_buf())] }
    }

    pub(crate) fn rotating(mut self, keep: usize) -> Self {
        self.paths.extend((1..=keep).filter_map(|n| rotated(&self.active, n)).map(PathName::Exact));
        self
    }

    pub(crate) fn atomic(mut self) -> Self {
        self.paths.push(PathName::Temporary(self.active.clone()));
        self
    }

    pub(crate) fn door_atomic(mut self) -> Self {
        self.paths.extend(door_temporary(&self.active).map(PathName::Exact));
        self.atomic()
    }

    pub(crate) fn quarantine(mut self) -> Self {
        self.paths.push(PathName::Quarantine(self.active.clone()));
        self
    }

    pub(crate) fn clash(&self, other: &Self) -> bool {
        self.paths.iter().any(|a| other.paths.iter().any(|b| match (a, b) {
            (PathName::Exact(path), family) | (family, PathName::Exact(path)) => family.matches(path),
            (PathName::Temporary(a), PathName::Temporary(b)) | (PathName::Quarantine(a), PathName::Quarantine(b)) => {
                a.file_name() == b.file_name() && same_parent(a, b)
            }
            _ => false,
        }))
    }

    pub(crate) fn filesystem(&self) -> std::io::Result<u64> {
        use std::os::unix::fs::MetadataExt;
        let parent = self.active.parent().ok_or_else(|| std::io::Error::other("no output parent"))?;
        let dev = std::fs::metadata(parent)?.dev();
        for path in &self.paths {
            if let PathName::Exact(path) = path
                && entry_device(path)?.is_some_and(|entry| entry != dev)
            {
                return Err(std::io::Error::other("optional file crosses a mount"));
            }
        }
        Ok(dev)
    }

    pub(crate) fn on_device(&self, device: u64) -> std::io::Result<bool> {
        use std::os::unix::fs::MetadataExt;
        let parent = self.active.parent().ok_or_else(|| std::io::Error::other("no output parent"))?;
        if std::fs::metadata(parent)?.dev() == device {
            return Ok(true);
        }
        for name in &self.paths {
            if let PathName::Exact(path) = name
                && entry_device(path)? == Some(device)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

}

fn entry_device(path: &Path) -> std::io::Result<Option<u64>> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(path) {
        Ok(meta) => Ok(Some(meta.dev())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Verify the same private parent is present before mutating one of its names.
#[derive(Debug)]
pub(crate) struct PrivateParent {
    path: PathBuf,
    identity: (u64, u64),
}

impl PrivateParent {
    pub(crate) fn capture(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let parent = path.parent().ok_or_else(|| std::io::Error::other("no output parent"))?;
        let meta = spud_store::fs::check_private_dir(parent).map_err(std::io::Error::other)?;
        Ok(Self { path: parent.to_path_buf(), identity: (meta.dev(), meta.ino()) })
    }

    pub(crate) fn check(&self) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let meta = spud_store::fs::check_private_dir(&self.path).map_err(std::io::Error::other)?;
        if (meta.dev(), meta.ino()) != self.identity {
            return Err(std::io::Error::other("output parent changed"));
        }
        Ok(())
    }
}

/// An active or rotated name can be mutated only if it is a private regular
/// file with a single name, or is missing. An existing managed symlink is
/// quarantined separately by linking and unlinking the entry itself.
pub(crate) fn mutable_file(path: &Path) -> std::io::Result<Option<(u64, u64, u64)>> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.nlink() == 1 => {
            spud_store::fs::check_private_meta(&meta, spud_store::fs::ModeRule::OwnerOnly)
                .map_err(std::io::Error::other)?;
            Ok(Some((meta.dev(), meta.ino(), meta.len())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        _ => Err(std::io::Error::other("unsafe output name")),
    }
}
/// Open a file for the optional collector, which opens no database. The
/// private directory and name admission keep it isolated from the required
/// files. A potentially blocking open or sync takes no spud-store lifecycle lock.
pub(crate) fn open_optional_file(path: &Path, append: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let parent = PrivateParent::capture(path)?;
    let previous = mutable_file(path)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(!append).append(append);
    if previous.is_none() && append {
        options.create_new(true).mode(0o600);
    }
    let file = options.open(path)?;
    if previous.is_none() && append {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    let meta = file.metadata()?;
    let identity = (meta.dev(), meta.ino());
    parent.check()?;
    if mutable_file(path)?.map(|(dev, ino, _)| (dev, ino)) != Some(identity)
        || previous.is_some_and(|(dev, ino, _)| (dev, ino) != identity)
    {
        return Err(std::io::Error::other("optional output name changed"));
    }
    Ok(file)
}

/// Parent directory custody for conversation-summary files: either an owner-only private directory
/// (`0700` dir / `0600` files, the default) or a setgid group-readable shared output directory
/// (`2750` dir / `0640` files, matching [`crate::output::SharedOutputDir`] for `spud-flow-out`).
/// Any looser mode (`0750`, `0755`, `0770`, `2770`, symlinks, wrong owner/group) is refused.
#[derive(Debug)]
pub(crate) enum SummaryParent {
    Private(PrivateParent),
    Shared(crate::output::SharedOutputDir),
}

impl SummaryParent {
    pub(crate) fn capture(path: &Path) -> std::io::Result<Self> {
        if let Ok(private) = PrivateParent::capture(path) {
            return Ok(Self::Private(private));
        }
        let parent = path.parent().ok_or_else(|| std::io::Error::other("no output parent"))?;
        crate::output::check_shared_output_dir(parent)
            .map(Self::Shared)
            .map_err(std::io::Error::other)
    }

    pub(crate) fn check(&self) -> std::io::Result<()> {
        match self {
            Self::Private(p) => p.check(),
            Self::Shared(s) => s.check_same().map_err(std::io::Error::other),
        }
    }

    pub(crate) fn mutable_file(&self, path: &Path) -> std::io::Result<Option<(u64, u64, u64)>> {
        use std::os::unix::fs::MetadataExt;
        match self {
            Self::Private(_) => mutable_file(path),
            Self::Shared(s) => match std::fs::symlink_metadata(path) {
                Ok(meta) => {
                    s.check_file(&meta).map_err(std::io::Error::other)?;
                    Ok(Some((meta.dev(), meta.ino(), meta.len())))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
        }
    }

    pub(crate) fn open_file(&self, path: &Path, append: bool) -> std::io::Result<std::fs::File> {
        use std::os::unix::fs::MetadataExt;
        match self {
            Self::Private(_) => open_optional_file(path, append),
            Self::Shared(s) => {
                self.check()?;
                let previous = self.mutable_file(path)?;
                let file = if append {
                    s.open_append(path).map_err(std::io::Error::other)?
                } else {
                    if previous.is_none() {
                        return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
                    }
                    std::fs::OpenOptions::new().read(true).open(path)?
                };
                let meta = file.metadata()?;
                s.check_file(&meta).map_err(std::io::Error::other)?;
                let identity = (meta.dev(), meta.ino());
                self.check()?;
                if self.mutable_file(path)?.map(|(dev, ino, _)| (dev, ino)) != Some(identity)
                    || previous.is_some_and(|(dev, ino, _)| (dev, ino) != identity)
                {
                    return Err(std::io::Error::other("optional output name changed"));
                }
                Ok(file)
            }
        }
    }
}

pub(crate) fn door_temporary(path: &Path) -> Option<PathBuf> {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name()?);
    name.push(".tmp");
    Some(path.with_file_name(name))
}

/// Atomic writes for the optional collector. The existing private directory,
/// exclusive temporary creation and name checks prevent writes through a link.
pub(crate) fn write_optional_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let parent = PrivateParent::capture(path)?;
    let previous = mutable_file(path)?.map(|(dev, ino, _)| (dev, ino));
    let temporary = door_temporary(path).ok_or_else(|| std::io::Error::other("no temporary name"))?;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
    let meta = file.metadata()?;
    let temp_inode = (meta.dev(), meta.ino());
    let owns_temp = || mutable_file(&temporary).is_ok_and(
        |current| current.is_some_and(|(dev, ino, _)| (dev, ino) == temp_inode),
    );
    let result = (|| {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        parent.check()?;
        if !owns_temp() || mutable_file(path)?.map(|(dev, ino, _)| (dev, ino)) != previous {
            return Err(std::io::Error::other("optional output name changed"));
        }
        std::fs::rename(&temporary, path)?;
        spud_store::fs::sync_dir(&parent.path).map_err(std::io::Error::other)
    })();
    if result.is_err() && parent.check().is_ok() && owns_temp() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spelling_parent_links_and_hard_links_are_all_the_same_file() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let a = real.join("a.jsonl");
        std::fs::write(&a, b"x").unwrap();
        let hard = real.join("b.jsonl");
        std::fs::hard_link(&a, &hard).unwrap();
        assert!(clashes(&a, std::slice::from_ref(&a)));
        assert!(clashes(&alias.join("a.jsonl"), std::slice::from_ref(&a)), "a parent through a link");
        assert!(clashes(&alias.join("missing.json"), &[real.join("missing.json")]), "a file not made yet, two spellings");
        assert!(clashes(&hard, std::slice::from_ref(&a)), "a hard link");
        let link = real.join("link.json");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        assert!(clashes(&link, std::slice::from_ref(&a)), "a final link to the file");
        assert!(!clashes(&real.join("c.jsonl"), &[a.clone(), hard.clone()]));
        assert_eq!(rotated(&a, 1).unwrap(), real.join("a.jsonl.1"));
    }
}
