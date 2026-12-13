//! Names owned by writers and configured inputs, including unpublished names.
use crate::claims::{DirIdentity, directory_contains, resolve};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Owner {
    Required(usize),
    Input,
    Device,
    Archive,
    Claims,
}

#[derive(Clone, Copy)]
enum Name {
    Exact,
    Directory,
    Prefix,
}

struct Entry {
    owner: Owner,
    path: PathBuf,
    resolved: PathBuf,
    identity: Option<DirIdentity>,
    name: Name,
}

#[derive(Default)]
pub(crate) struct Paths(Vec<Entry>);

impl Paths {
    fn add(&mut self, owner: Owner, path: &Path, name: Name) {
        let identity = std::fs::metadata(path).ok().as_ref().map(DirIdentity::of);
        self.0.push(Entry { owner, path: path.to_owned(), resolved: resolve(path), identity, name });
    }

    pub(crate) fn file(&mut self, owner: Owner, path: &Path) {
        self.add(owner, path, Name::Exact);
    }

    pub(crate) fn directory(&mut self, owner: Owner, path: &Path) {
        // A dedicated directory owns every current and future name underneath it.
        self.add(owner, path, Name::Directory);
    }

    pub(crate) fn rotations(&mut self, owner: Owner, path: &Path) {
        self.file(owner, path);
        for i in 1..=crate::output::MAX_KEEP {
            if let Some(name) = path.file_name() {
                let mut rotated = name.to_os_string();
                rotated.push(format!(".{i}"));
                self.file(owner, &path.with_file_name(rotated));
            }
        }
    }

    pub(crate) fn snapshot(&mut self, owner: Owner, path: &Path) {
        self.atomic(owner, path, ".new", Name::Exact);
    }

    pub(crate) fn private_atomic(&mut self, owner: Owner, path: &Path) {
        self.atomic(owner, path, ".tmp-", Name::Prefix);
    }

    fn atomic(&mut self, owner: Owner, path: &Path, suffix: &str, temporary: Name) {
        self.file(owner, path);
        if let Some(file) = path.file_name() {
            let mut name = std::ffi::OsString::from(".");
            name.push(file);
            name.push(suffix);
            self.add(owner, &path.with_file_name(name), temporary);
        }
    }

    pub(crate) fn conflicts_with(&self, owner: Owner) -> bool {
        self.0.iter().filter(|a| a.owner == owner).any(|a| {
            self.0.iter().any(|b| b.owner != owner && a.overlaps(b))
        })
    }

    pub(crate) fn paths_except(&self, owner: Owner) -> impl Iterator<Item = &Path> {
        self.0.iter().filter_map(move |entry| (entry.owner != owner).then_some(entry.path.as_path()))
    }

    pub(crate) fn required_paths(&self) -> impl Iterator<Item = &Path> {
        self.0.iter().filter_map(|entry| matches!(entry.owner, Owner::Required(_)).then_some(entry.path.as_path()))
    }
}

impl Entry {
    fn overlaps(&self, other: &Self) -> bool {
        self.identity.is_some_and(|id| other.identity == Some(id))
            || self.contains(other)
            || other.contains(self)
    }

    fn contains(&self, other: &Self) -> bool {
        if matches!(self.name, Name::Directory) && directory_contains(&self.path, &other.path) {
            return true;
        }
        [&self.path, &self.resolved].iter().any(|base| [&other.path, &other.resolved].iter().any(|target| {
            if matches!(self.name, Name::Prefix)
                && let (Some(parent), Some(prefix)) = (base.parent(), base.file_name())
                && let Ok(relative) = target.strip_prefix(parent)
                && let Some(first) = relative.components().next()
                && first.as_os_str().as_encoded_bytes().starts_with(prefix.as_encoded_bytes())
            {
                return true;
            }
            target.starts_with(base)
        }))
    }
}
