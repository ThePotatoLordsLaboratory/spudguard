//! The companion stream lives outside the directories scanned by either gateway.
use super::{
    Config, Intent, MAX_AUDIT, RegistryHome, STORE_NAME, Step, check_stage, publish, read_optional, registry_sha, remove,
};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, Metadata},
    io::{self, ErrorKind},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
};

const NAME: &str = "audit.log";
const STAGE: &str = ".audit.log.stage";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(in crate::gateway_listen) struct Identity {
    name: String,
    dev: u64,
    ino: u64,
}

pub(in crate::gateway_listen) struct Directory {
    dir: File,
    path: PathBuf,
    pub(in crate::gateway_listen) identity: Identity,
}

pub(super) fn pin_dir(path: &Path) -> std::io::Result<File> {
    // Pin without traversing a symlink at the final component.
    const O_PATH: i32 = 1 << 21;
    let dir = fs::OpenOptions::new().read(true).custom_flags(O_PATH | crate::site::O_NOFOLLOW).open(path)?;
    if !dir.metadata()?.is_dir() {
        return Err(std::io::Error::from(std::io::ErrorKind::NotADirectory));
    }
    Ok(dir)
}

pub(super) fn companion_path(registry: &Path) -> Result<PathBuf> {
    let name = registry.file_name().and_then(|name| name.to_str()).ok_or(Error::new("floor_audit_parent"))?;
    Ok(registry.with_file_name(format!("{name}.floors-audit")))
}

fn private_root_dir(meta: &Metadata) -> bool {
    meta.is_dir() && meta.uid() == 0 && meta.gid() == 0 && meta.mode() & 0o7777 == 0o700
}

fn dir_id(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

struct DirectoryPrefix {
    path: PathBuf,
    complete: bool,
}

// Walk in lookup order, so a missing suffix is distinct from a dangling
// symlink. Components strip trailing separators before the no-follow lookup.
fn directory_prefix(path: &Path) -> Result<DirectoryPrefix> {
    let mut dir = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => {
                dir.pop();
                continue;
            }
            Component::Normal(_) => (),
            Component::Prefix(_) => return Err(Error::new("gateway_config")),
        }
        let mut next = dir.join(component.as_os_str());
        let meta = match fs::symlink_metadata(&next) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(DirectoryPrefix { path: dir, complete: false }),
            Err(e) => return Err(e.into()),
        };
        let meta = if meta.is_symlink() {
            next = fs::canonicalize(&next).map_err(|e| match e.kind() {
                ErrorKind::NotFound | ErrorKind::NotADirectory => Error::new("floor_config_alias_dangling"),
                _ => e.into(),
            })?;
            fs::metadata(&next)?
        } else {
            meta
        };
        if !meta.is_dir() {
            let parent = next.parent().ok_or(Error::new("gateway_config"))?;
            return Ok(DirectoryPrefix { path: parent.to_owned(), complete: false });
        }
        dir = next;
    }
    Ok(DirectoryPrefix { path: dir, complete: true })
}

pub(in crate::gateway_listen) fn directory(companion: &Path) -> Result<Directory> {
    let parent = companion.parent().ok_or(Error::new("floor_audit_parent"))?;
    let name = companion.file_name().and_then(|name| name.to_str()).ok_or(Error::new("floor_audit_parent"))?;
    let mut dir = pin_dir(Path::new("/"))?;
    for component in parent.components() {
        let part = match component {
            Component::RootDir => continue,
            Component::Normal(part) => part,
            _ => return Err(Error::new("floor_audit_parent")),
        };
        dir = pin_dir(&fd_path(&dir).join(part)).map_err(|_| Error::new("floor_audit_parent"))?;
    }
    let meta = dir.metadata()?;
    if spud_store::fs::current_uid() != 0 || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(Error::new("floor_audit_parent"));
    }

    let child = pin_dir(&fd_path(&dir).join(name)).map_err(|_| Error::new("floor_audit_directory"))?;
    let meta = child.metadata()?;
    if !private_root_dir(&meta) {
        return Err(Error::new("floor_audit_directory"));
    }
    let (dev, ino) = dir_id(&meta);
    let identity = Identity { name: name.into(), dev, ino };
    Ok(Directory { dir: File::open(fd_path(&child))?, path: companion.to_owned(), identity })
}

fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

impl Directory {
    pub(super) fn check_unoccupied(&self, cfg: &Config, home: &RegistryHome) -> Result<()> {
        let store = cfg.state_dir.join(STORE_NAME);
        let private = home.private_dir();
        let scanned = [cfg.state_dir.as_path(), &home.dir, &private, &store]
            .into_iter()
            .chain(cfg.consumer.iter().map(|c| c.export_dir.as_path()));
        let other = cfg.pull_inbox_dir.as_deref().into_iter().chain(
            cfg.consumer.iter().flat_map(|c| std::iter::once(c.ack_file.as_path()).chain(c.ack_file.parent())),
        );
        let parents = self
            .path
            .ancestors()
            .skip(1)
            .map(|path| fs::metadata(path).map(|meta| dir_id(&meta)))
            .collect::<io::Result<Vec<_>>>()?;
        let own = (self.identity.dev, self.identity.ino);
        let mut occupied = false;
        for (path, scans_children) in scanned.map(|path| (path, true)).chain(other.map(|path| (path, false))) {
            let prefix = directory_prefix(path)?;
            for (index, dir) in prefix.path.ancestors().enumerate() {
                let id = dir_id(&fs::metadata(dir)?);
                occupied |= id == own || (scans_children && prefix.complete && index == 0 && parents.contains(&id));
            }
        }
        if occupied {
            return Err(Error::new("floor_audit_occupied"));
        }
        Ok(())
    }

    pub(super) fn check_entries(&self) -> Result<()> {
        for entry in fs::read_dir(fd_path(&self.dir))? {
            let entry = entry?;
            match entry.file_name().to_str() {
                Some(NAME) => (),
                Some(STAGE) => check_stage(&entry.path(), "floor_audit_stage_foreign")?,
                _ => return Err(Error::new("floor_audit_directory")),
            }
        }
        Ok(())
    }

    pub(super) fn check_identity(&self) -> Result<()> {
        let meta = fs::symlink_metadata(&self.path).map_err(|_| Error::new("floor_audit_identity"))?;
        if !private_root_dir(&meta) || dir_id(&meta) != (self.identity.dev, self.identity.ino) {
            return Err(Error::new("floor_audit_identity"));
        }
        Ok(())
    }

    pub(super) fn bytes(&self) -> Result<Vec<u8>> {
        Ok(read_optional(&fd_path(&self.dir).join(NAME), MAX_AUDIT)?.unwrap_or_default())
    }

    pub(super) fn finish(&self, intent: &Intent, step: &impl Fn(Step) -> Result<()>) -> Result<()> {
        let dir = fd_path(&self.dir);
        let mut trail = self.bytes()?;
        let (prefix, tail) = trail.split_at_checked(intent.audit_offset).ok_or(Error::new("floor_audit_conflict"))?;
        if registry_sha(prefix) != intent.audit_before_sha256 {
            return Err(Error::new("floor_audit_conflict"));
        }
        let lines = intent.audit.as_bytes();
        step(Step::AuditBefore)?;
        self.check_identity()?;
        match tail {
            tail if tail == lines => {
                remove(&dir.join(STAGE))?;
                self.dir.sync_all()?;
            }
            [] => {
                if (trail.len() + lines.len()) as u64 > MAX_AUDIT {
                    return Err(Error::new("floor_audit_capacity"));
                }
                trail.extend_from_slice(lines);
                publish(&dir.join(NAME), &dir.join(STAGE), &trail, || {
                    step(Step::AuditStaged)?;
                    self.check_identity()
                })?;
                self.dir.sync_all()?;
            }
            _ => return Err(Error::new("floor_audit_conflict")),
        }
        step(Step::AuditPublished)
    }
}
