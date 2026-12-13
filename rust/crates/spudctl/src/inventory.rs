//! `spudctl inventory`: hash every file of a release directory.
//!
//! The inventory is the release identity: the release ID is
//! `digest(canonical({"schema", "files": {path: {sha256, size, exec}}}))`, so it
//! does not depend on where the tree lives. Walks are lstat-only, never follow
//! symlinks, refuse special files and hard links, and are bounded in files,
//! bytes, depth and path length. Every file is opened `O_NOFOLLOW`, checked to be
//! the same inode that was lstat'ed, and must still have its lstat size.

use crate::error::{Result, ensure, rej};
use spud_proto::{Map, Sha256Hex, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Schema tag of an inventory document.
pub const INVENTORY_SCHEMA: &str = "spudguard.inventory.v1";

/// Walk budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InventoryLimits {
    /// Maximum regular files.
    pub max_files: usize,
    /// Maximum directories.
    pub max_dirs: usize,
    /// Maximum bytes of one file.
    pub max_file_bytes: u64,
    /// Maximum bytes in total.
    pub max_total_bytes: u64,
    /// Maximum directory depth below the root.
    pub max_depth: usize,
    /// Strict mode, for installed release trees: no group/world-writable files or
    /// directories, and files owned by root or the current user.
    pub strict: bool,
}

impl InventoryLimits {
    /// Default budgets; `strict` for installed trees.
    pub const fn default_for(strict: bool) -> Self {
        InventoryLimits {
            max_files: 50_000,
            max_dirs: 10_000,
            max_file_bytes: 1024 * 1024 * 1024,
            max_total_bytes: 8 * 1024 * 1024 * 1024,
            max_depth: 32,
            strict,
        }
    }
}

/// One file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    /// sha256 of the content.
    pub sha256: Sha256Hex,
    /// Size in bytes.
    pub size: u64,
    /// Any execute bit set.
    pub exec: bool,
}

/// A release tree inventory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inventory {
    /// Relative `/`-separated path → entry, sorted.
    pub files: BTreeMap<String, FileEntry>,
    /// Sum of sizes.
    pub total_bytes: u64,
}

impl Inventory {
    /// The canonical document.
    pub fn to_value(&self) -> Value {
        let mut files = Map::new();
        for (p, e) in &self.files {
            let mut m = Map::new();
            m.insert("sha256".into(), Value::from(e.sha256.as_str()));
            m.insert("size".into(), Value::from(e.size));
            m.insert("exec".into(), Value::from(e.exec));
            files.insert(p.clone(), Value::Object(m));
        }
        let mut doc = Map::new();
        doc.insert("schema".into(), Value::from(INVENTORY_SCHEMA));
        doc.insert("files".into(), Value::Object(files));
        Value::Object(doc)
    }

    /// The release ID: `digest(canonical(document))`.
    pub fn digest(&self) -> Sha256Hex {
        spud_proto::digest::digest_value(&self.to_value())
    }

    /// Paths that differ (added, removed or changed) between two inventories.
    pub fn diff(&self, other: &Inventory) -> Vec<String> {
        let mut out = Vec::new();
        for (p, e) in &self.files {
            if other.files.get(p) != Some(e) {
                out.push(p.clone());
            }
        }
        for p in other.files.keys() {
            if !self.files.contains_key(p) {
                out.push(p.clone());
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Whether `rel` is an executable file in this inventory.
    pub fn is_executable(&self, rel: &str) -> bool {
        self.files.get(rel).is_some_and(|e| e.exec)
    }
}

/// A safe relative path: `/`-separated, no empty, `.` or `..` components, no
/// leading `/`, printable non-space ASCII or non-control Unicode, ≤ 1024 bytes.
pub fn is_valid_rel_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 1024
        && !p.starts_with('/')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && c.len() <= 255)
        && p.chars().all(|c| !c.is_control() && c != '\\')
}

/// Hash a tree. The root must be a real directory (not a symlink).
pub fn inventory(root: &Path, limits: &InventoryLimits) -> Result<Inventory> {
    let rm = fs::symlink_metadata(root).map_err(|_| rej("inventory_root_missing"))?;
    ensure(rm.is_dir() && !rm.file_type().is_symlink(), "inventory_root_not_directory")?;
    if limits.strict {
        check_strict(&rm)?;
    }
    let mut inv = Inventory::default();
    let mut stack: Vec<(std::path::PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    let mut dirs = 0usize;
    while let Some((dir, prefix, depth)) = stack.pop() {
        dirs = dirs.saturating_add(1);
        ensure(dirs <= limits.max_dirs, "inventory_too_many_dirs")?;
        let mut names = Vec::new();
        for ent in fs::read_dir(&dir)? {
            let ent = ent?;
            let name = ent.file_name().into_string().map_err(|_| rej("inventory_path_invalid"))?;
            names.push(name);
            ensure(names.len() <= limits.max_files.saturating_add(limits.max_dirs), "inventory_too_many_files")?;
        }
        names.sort();
        for name in names {
            let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            ensure(is_valid_rel_path(&rel), "inventory_path_invalid")?;
            let path = dir.join(&name);
            let meta = fs::symlink_metadata(&path)?;
            let ft = meta.file_type();
            ensure(!ft.is_symlink(), "inventory_symlink")?;
            ensure(meta.mode() & 0o6000 == 0, "inventory_setid")?;
            if limits.strict {
                check_strict(&meta)?;
            }
            if ft.is_dir() {
                ensure(depth < limits.max_depth, "inventory_too_deep")?;
                stack.push((path, rel, depth.saturating_add(1)));
            } else if ft.is_file() {
                ensure(meta.nlink() == 1, "inventory_hardlink")?;
                ensure(meta.len() <= limits.max_file_bytes, "inventory_file_too_large")?;
                inv.total_bytes = inv.total_bytes.saturating_add(meta.len());
                ensure(inv.total_bytes <= limits.max_total_bytes, "inventory_too_large")?;
                let sha256 = hash_file(&path, &meta)?;
                inv.files.insert(rel, FileEntry { sha256, size: meta.len(), exec: meta.mode() & 0o111 != 0 });
                ensure(inv.files.len() <= limits.max_files, "inventory_too_many_files")?;
            } else {
                return Err(rej("inventory_special_file"));
            }
        }
    }
    Ok(inv)
}

fn check_strict(meta: &fs::Metadata) -> Result<()> {
    let me = spud_store::fs::current_uid();
    ensure(meta.uid() == 0 || meta.uid() == me, "inventory_owner")?;
    ensure(meta.mode() & 0o022 == 0, "inventory_writable")
}

fn hash_file(path: &Path, before: &fs::Metadata) -> Result<Sha256Hex> {
    let f = spud_store::fs::open_regular_reader(path)?;
    #[cfg(test)]
    tests::pause();
    let opened = f.metadata()?;
    ensure(opened.dev() == before.dev() && opened.ino() == before.ino(), "inventory_changed")?;
    let mut h = spud_proto::digest::Sha256Hasher::new();
    let mut n: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    let mut r = f.take(before.len().saturating_add(1));
    loop {
        let k = r.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(buf.get(..k).ok_or_else(|| rej("io_error"))?);
        n = n.saturating_add(k as u64);
    }
    ensure(n == before.len(), "inventory_changed")?;
    Ok(h.finish())
}

/// A release ID: 64 lowercase hex characters.
pub fn parse_release_id(s: &str) -> Result<Sha256Hex> {
    Sha256Hex::parse(s).map_err(|_| rej("invalid_release_id"))
}

#[cfg(test)]
mod tests {
    mod lifetime_probe {
        include!("../../spud-store/tests/support/consumer_lifetimes.rs");
    }

    use super::*;
    use proptest::prelude::*;
    use std::os::unix::fs::PermissionsExt;

    fn tree() -> tempfile::TempDir {
        let d = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        fs::create_dir_all(d.path().join("bin")).unwrap();
        fs::write(d.path().join("bin/sg-verify"), b"\x7fELF...").unwrap();
        fs::set_permissions(d.path().join("bin/sg-verify"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(d.path().join("release.json"), b"{}").unwrap();
        fs::set_permissions(d.path().join("release.json"), fs::Permissions::from_mode(0o644)).unwrap();
        d
    }

    thread_local! {
        static PAUSE: std::cell::RefCell<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>> = const { std::cell::RefCell::new(None) };
    }
    pub(super) fn pause() {
        PAUSE.with(|p| {
            if let Some((ready, close)) = p.borrow_mut().take() {
                ready.send(()).unwrap();
                close.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
            }
        });
    }

    #[test]
    fn inventory_streaming_hash_excludes_sqlite_through_actual_close() {
        let d = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = d.path().join("input.sqlite");
        lifetime_probe::initialize(&path);
        let p = path.clone();
        lifetime_probe::boundary(&path, move |ready, close| {
            PAUSE.with(|p| *p.borrow_mut() = Some((ready, close)));
            hash_file(&p, &fs::symlink_metadata(&p).unwrap()).unwrap();
        });
    }
    #[test]
    fn inventory_hashes_every_file_and_is_location_independent() {
        let a = tree();
        let b = tree();
        let ia = inventory(a.path(), &InventoryLimits::default_for(true)).unwrap();
        let ib = inventory(b.path(), &InventoryLimits::default_for(true)).unwrap();
        assert_eq!(ia.files.len(), 2);
        assert_eq!(ia.digest(), ib.digest());
        assert!(ia.is_executable("bin/sg-verify"));
        assert_eq!(
            ia.files["release.json"].sha256.as_str(),
            "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );
        // Any content change changes the release ID, and diff names the file.
        fs::write(b.path().join("release.json"), b"[]").unwrap();
        let ib2 = inventory(b.path(), &InventoryLimits::default_for(true)).unwrap();
        assert_ne!(ia.digest(), ib2.digest());
        assert_eq!(ia.diff(&ib2), vec!["release.json".to_string()]);
        // Executable-bit changes are part of the identity.
        fs::set_permissions(a.path().join("release.json"), fs::Permissions::from_mode(0o755)).unwrap();
        let ia2 = inventory(a.path(), &InventoryLimits::default_for(true)).unwrap();
        assert_ne!(ia.digest(), ia2.digest());
    }

    #[test]
    fn inventory_refuses_symlinks_hardlinks_and_writable_trees() {
        let a = tree();
        std::os::unix::fs::symlink("/etc/passwd", a.path().join("evil")).unwrap();
        assert_eq!(inventory(a.path(), &InventoryLimits::default_for(false)).unwrap_err().code(), "inventory_symlink");
        let b = tree();
        fs::hard_link(b.path().join("release.json"), b.path().join("bin/alias")).unwrap();
        assert_eq!(inventory(b.path(), &InventoryLimits::default_for(false)).unwrap_err().code(), "inventory_hardlink");
        let c = tree();
        fs::set_permissions(c.path().join("release.json"), fs::Permissions::from_mode(0o666)).unwrap();
        assert!(inventory(c.path(), &InventoryLimits::default_for(false)).is_ok());
        assert_eq!(inventory(c.path(), &InventoryLimits::default_for(true)).unwrap_err().code(), "inventory_writable");
        let link_root = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let l = link_root.path().join("link");
        std::os::unix::fs::symlink(c.path(), &l).unwrap();
        assert_eq!(
            inventory(&l, &InventoryLimits::default_for(false)).unwrap_err().code(),
            "inventory_root_not_directory"
        );
    }

    #[test]
    fn inventory_enforces_budgets() {
        let a = tree();
        let small = InventoryLimits { max_files: 1, ..InventoryLimits::default_for(false) };
        assert_eq!(inventory(a.path(), &small).unwrap_err().code(), "inventory_too_many_files");
        let tiny = InventoryLimits { max_file_bytes: 3, ..InventoryLimits::default_for(false) };
        assert_eq!(inventory(a.path(), &tiny).unwrap_err().code(), "inventory_file_too_large");
        let flat = InventoryLimits { max_depth: 0, ..InventoryLimits::default_for(false) };
        assert_eq!(inventory(a.path(), &flat).unwrap_err().code(), "inventory_too_deep");
    }

    #[test]
    fn release_ids_are_strict_hex() {
        assert!(parse_release_id(&"a".repeat(64)).is_ok());
        assert!(parse_release_id(&"A".repeat(64)).is_err());
        assert!(parse_release_id("../../etc").is_err());
    }

    proptest! {
        #[test]
        fn rel_path_validator_never_accepts_traversal(s in "[a-z./]{0,24}") {
            if is_valid_rel_path(&s) {
                prop_assert!(!s.split('/').any(|c| c == ".." || c == "." || c.is_empty()));
                prop_assert!(!s.starts_with('/'));
            }
        }
    }
}
