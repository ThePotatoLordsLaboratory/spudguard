//! The file side of a snapshot: owner-only, never through a link, whole or not at all.
//!
//! One file in one folder. The folder must exist, be the owner's, be closed to everyone else
//! and be reached by its real path (absolute, no `..`, no symbolic link anywhere). It is opened
//! once, checked on the open descriptor, and every later step names the file through that
//! descriptor, so swapping the folder afterwards changes nothing.
//!
//! [`write_atomic`] fills a new `0600` file beside the destination, syncs it, renames it into
//! place and syncs the folder. A reader sees the old file or the new one. Any error removes the
//! new file; only a crash can leave one behind, and it is as private as the folder.
//!
//! `spud_response::readiness::snapshot` has the same file, alike from `type Result` down:
//! neither crate depends on the other.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

// Linux's values: this crate links no libc binding. Where one is wrong, the `lstat` checks and
// the comparison of what was opened with what was checked still stand.
const ARM: bool = cfg!(any(target_arch = "aarch64", target_arch = "arm"));
const O_DIRECTORY: i32 = if ARM { 0x4000 } else { 0x10000 };
const O_NOFOLLOW: i32 = if ARM { 0x8000 } else { 0x20000 };
const O_NONBLOCK: i32 = 0x800;

/// The kernel owns a process's `/proc` folder to its effective user.
fn current_uid() -> Result<u32> {
    Ok(io(fs::metadata("/proc/self"))?.uid())
}

type Result<T> = std::result::Result<T, Fault>;

/// Why it was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    /// Not a plain absolute path to a file.
    Path,
    /// The folder is missing, reached through a link, not the owner's, or open to others.
    Parent,
    /// What is already there is not the owner's ordinary file.
    Destination,
    /// There is no file to read.
    Missing,
    /// The file is not an ordinary, owner-only `0600` file with one name.
    Custody,
    /// It is larger than it may be.
    TooLarge,
    /// The system failed.
    Io,
}

fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| Fault::Io)
}

fn permissions(m: &Metadata) -> u32 {
    m.mode() & 0o7777
}

/// An ordinary file with one name, the owner's, `0600`.
pub(super) fn is_private(m: &Metadata, uid: u32) -> bool {
    m.is_file() && m.uid() == uid && m.nlink() == 1 && permissions(m) == 0o600
}

/// The owner's folder, closed to everyone else.
pub(super) fn is_closed(m: &Metadata, uid: u32) -> bool {
    m.is_dir() && m.uid() == uid && m.mode() & 0o077 == 0
}

/// A file's place: its checked, open folder and its name in it.
pub(super) struct Place {
    folder: File,
    name: OsString,
    uid: u32,
}

impl Place {
    pub(super) fn open(path: &Path) -> Result<Self> {
        // One spelling only: no `.`, `..`, doubled or trailing slash.
        let plain = path.is_absolute()
            && path.components().skip(1).all(|c| matches!(c, Component::Normal(_)))
            && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str();
        let (true, Some(parent), Some(name)) = (plain, path.parent(), path.file_name()) else {
            return Err(Fault::Path);
        };
        // The real path, so no part of it is a link.
        if !fs::canonicalize(parent).is_ok_and(|real| real == parent) {
            return Err(Fault::Parent);
        }
        let uid = current_uid()?;
        let folder = OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY | O_NOFOLLOW)
            .open(parent)
            .map_err(|_| Fault::Parent)?;
        if !folder.metadata().is_ok_and(|m| is_closed(&m, uid)) {
            return Err(Fault::Parent);
        }
        Ok(Place { folder, name: name.to_owned(), uid })
    }

    /// `name` in the open folder.
    fn at(&self, name: &OsStr) -> PathBuf {
        Path::new("/proc/self/fd").join(self.folder.as_raw_fd().to_string()).join(name)
    }

    /// What a rename may replace: nothing, or the owner's ordinary file whatever its mode.
    fn replaceable(&self) -> Result<()> {
        match fs::symlink_metadata(self.at(&self.name)) {
            Ok(m) if m.is_file() && m.uid() == self.uid => Ok(()),
            Ok(_) => Err(Fault::Destination),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(_) => Err(Fault::Io),
        }
    }
}

/// A new file beside the destination, removed again unless it is put in place.
pub(super) struct Temp<'a> {
    place: &'a Place,
    path: PathBuf,
    file: File,
    placed: bool,
}

impl<'a> Temp<'a> {
    pub(super) fn create(place: &'a Place) -> Result<Self> {
        let path = place.at(OsStr::new(&format!(".spudguard-snapshot-{}.tmp", uuid::Uuid::new_v4().simple())));
        let file =
            io(OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(O_NOFOLLOW).open(&path))?;
        Ok(Temp { place, path, file, placed: false })
    }

    pub(super) fn fill(&mut self, bytes: &[u8]) -> Result<()> {
        io(self.file.write_all(bytes))?;
        // The umask may have taken the owner's own bits away.
        io(self.file.set_permissions(Permissions::from_mode(0o600)))?;
        io(self.file.sync_all())?;
        let m = io(self.file.metadata())?;
        if is_private(&m, self.place.uid) && usize::try_from(m.len()) == Ok(bytes.len()) {
            Ok(())
        } else {
            Err(Fault::Io)
        }
    }

    /// Rename it into place. If only the folder's sync fails, it is in place and this is still
    /// an error: it may not survive a power cut.
    pub(super) fn put_in_place(mut self) -> Result<()> {
        io(fs::rename(&self.path, self.place.at(&self.place.name)))?;
        self.placed = true;
        io(self.place.folder.sync_all())
    }
}

impl Drop for Temp<'_> {
    fn drop(&mut self) {
        if !self.placed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Write `bytes` as the whole of `path`, or leave it as it was.
pub(super) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let place = Place::open(path)?;
    place.replaceable()?;
    let mut temp = Temp::create(&place)?;
    temp.fill(bytes)?;
    temp.put_in_place()
}

/// The whole of `path`, at most `max` bytes.
pub(super) fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    let place = Place::open(path)?;
    let at = place.at(&place.name);
    let before = fs::symlink_metadata(&at).map_err(|e| match e.kind() {
        ErrorKind::NotFound => Fault::Missing,
        _ => Fault::Io,
    })?;
    if !is_private(&before, place.uid) {
        return Err(Fault::Custody);
    }
    let file =
        OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK).open(&at).map_err(|_| Fault::Custody)?;
    let m = io(file.metadata())?;
    if !is_private(&m, place.uid) || (m.dev(), m.ino()) != (before.dev(), before.ino()) {
        return Err(Fault::Custody);
    }
    let max = u64::try_from(max).unwrap_or(u64::MAX);
    if m.len() > max {
        return Err(Fault::TooLarge);
    }
    let mut bytes = Vec::new();
    io(file.take(max.saturating_add(1)).read_to_end(&mut bytes))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(Fault::TooLarge);
    }
    Ok(bytes)
}
