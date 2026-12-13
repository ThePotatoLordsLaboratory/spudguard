//! The Overview's connections by kind (Wave 26C): the protocols of the newest finished daily
//! network summary in `network_summary_dir`, the most flows first.
//!
//! Read with `std::fs` only, never through the store's leased open (which could hold the
//! process-wide SQLite lock registry while a large file is read): the folder and the file must be
//! the owner's and private, the file a regular one of at most [`MAX_SUMMARY_BYTES`], and the
//! handle opened the very file that was listed. The read runs on a thread of its own, at most one
//! at a time, and the page waits for it [`READ_SECONDS`] at most; the last answer is kept until
//! the newest file changes, so most pages read nothing.
use serde::Deserialize;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

/// The largest summary read (the console's own reader's bound).
pub(crate) const MAX_SUMMARY_BYTES: u64 = 8 * 1024 * 1024;
/// Longest a page waits for a read.
pub(crate) const READ_SECONDS: u64 = 2;
/// Entries of the folder looked at, at most.
const MAX_ENTRIES: usize = 4096;
/// Longest protocol name kept.
const MAX_NAME: usize = 32;

/// What names the file read: its name, size, inode and change time.
type Key = (String, u64, u64, i64);

#[derive(Default)]
struct State {
    key: Option<Key>,
    value: Option<Vec<(String, u64)>>,
    busy: bool,
}

/// The last answer, shared by every clone of the reader.
#[derive(Clone, Default)]
pub(crate) struct ConnTypes(Arc<Mutex<State>>);

impl std::fmt::Debug for ConnTypes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConnTypes")
    }
}

#[derive(Deserialize)]
struct Doc {
    protocols: Vec<Protocol>,
}

#[derive(Deserialize)]
struct Protocol {
    number: u8,
    name: Option<String>,
    traffic: Flows,
}

#[derive(Deserialize)]
struct Flows {
    flows: u64,
}

fn private(meta: &std::fs::Metadata, owner: u32) -> bool {
    meta.uid() == owner && meta.mode() & 0o077 == 0
}

/// `YYYY-MM-DD`.
fn is_day(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 10 && b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
}

/// The newest `YYYY-MM-DD.json` before `today`, with what names it.
fn newest(dir: &Path, owner: u32, today: &str) -> Option<(PathBuf, Key)> {
    if !dir.is_absolute() || dir.components().any(|c| c == std::path::Component::ParentDir) {
        return None;
    }
    let meta = std::fs::symlink_metadata(dir).ok()?;
    if !meta.is_dir() || !private(&meta, owner) {
        return None;
    }
    let mut best: Option<String> = None;
    for entry in std::fs::read_dir(dir).ok()?.take(MAX_ENTRIES) {
        let name = entry.ok()?.file_name().into_string().ok();
        let Some(day) = name.as_deref().and_then(|n| n.strip_suffix(".json")).filter(|d| is_day(d) && *d < today) else { continue };
        if best.as_deref().is_none_or(|b| day > b) {
            best = Some(day.to_owned());
        }
    }
    let path = dir.join(format!("{}.json", best?));
    let listed = std::fs::symlink_metadata(&path).ok()?;
    if !listed.is_file() || !private(&listed, owner) || listed.len() > MAX_SUMMARY_BYTES {
        return None;
    }
    let key = (path.file_name()?.to_string_lossy().into_owned(), listed.len(), listed.ino(), listed.ctime());
    Some((path, key))
}

/// Read and count one summary. `None` for anything not of its shape.
fn read(path: &Path, key: &Key, owner: u32) -> Option<Vec<(String, u64)>> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    // The handle is the file that was listed: not one swapped in since, nor through a link.
    if !meta.is_file() || meta.ino() != key.2 || meta.len() > MAX_SUMMARY_BYTES || !private(&meta, owner) {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_SUMMARY_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_SUMMARY_BYTES {
        return None;
    }
    let doc: Doc = serde_json::from_slice(&bytes).ok()?;
    Some(count(doc))
}

fn count(doc: Doc) -> Vec<(String, u64)> {
    let mut rows: Vec<(String, u64)> = doc
        .protocols
        .into_iter()
        .filter(|p| p.traffic.flows > 0)
        .map(|p| {
            let name = p
                .name
                .map(|n| n.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ')).take(MAX_NAME).collect::<String>())
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| format!("IP protocol {}", p.number));
            (name, p.traffic.flows)
        })
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rows.truncate(spud_console::live::DASH_ROWS);
    rows
}

impl ConnTypes {
    /// The connections by kind of the newest finished day in `dir`, whose owner must be `owner`.
    /// `today` is `YYYY-MM-DD` (UTC). `None` when there is none to read, or none could be read in
    /// time and none was read before.
    pub(crate) fn get(&self, dir: &Path, owner: u32, today: &str) -> Option<Vec<(String, u64)>> {
        let (path, key) = newest(dir, owner, today)?;
        {
            let mut state = self.0.lock().ok()?;
            if state.key.as_ref() == Some(&key) {
                return state.value.clone();
            }
            if state.busy {
                return None;
            }
            state.busy = true;
        }
        let (tx, rx) = mpsc::channel();
        let shared = self.0.clone();
        let spawned = std::thread::Builder::new().name("spudd-conn-types".into()).spawn(move || {
            let value = read(&path, &key, owner);
            if let Ok(mut state) = shared.lock() {
                state.busy = false;
                state.key = Some(key);
                state.value.clone_from(&value);
            }
            let _ = tx.send(value);
        });
        if spawned.is_err() {
            if let Ok(mut state) = self.0.lock() {
                state.busy = false;
            }
            return None;
        }
        rx.recv_timeout(Duration::from_secs(READ_SECONDS)).ok().flatten()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn summary(protocols: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"schema": "x", "protocols": protocols, "other": 1})).unwrap()
    }

    #[test]
    fn the_newest_finished_day_is_counted_once_and_kept_until_it_changes() {
        let dir = tempfile::Builder::new().prefix("net-").tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = std::fs::metadata(dir.path()).unwrap().uid();
        let write = |name: &str, bytes: &[u8]| {
            let p = dir.path().join(name);
            std::fs::write(&p, bytes).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        write("2026-12-10.json", &summary(serde_json::json!([{"number": 6, "name": "TCP", "traffic": {"flows": 5}}])));
        write("2026-12-11.json", &summary(serde_json::json!([
            {"number": 17, "name": "UDP", "traffic": {"flows": 40}},
            {"number": 6, "name": "TCP<script>", "traffic": {"flows": 90}},
            {"number": 1, "name": null, "traffic": {"flows": 2}},
            {"number": 2, "name": "IGMP", "traffic": {"flows": 0}},
        ])));
        // Today's is not finished, and is not read.
        write("2026-12-12.json", b"not json");
        // Not named as a day (an editor's copy sorts after the real one): not read.
        write("2026-12-11~.json", b"not json");
        write("2026-12-11-copy.json", b"not json");
        write("2026-12-110.json", b"not json");
        let cache = ConnTypes::default();
        let rows = cache.get(dir.path(), owner, "2026-12-12").unwrap();
        assert_eq!(rows, vec![("TCPscript".to_owned(), 90), ("UDP".to_owned(), 40), ("IP protocol 1".to_owned(), 2)]);
        assert_eq!(cache.get(dir.path(), owner, "2026-12-12"), Some(rows));
        // Readable by others: not read.
        std::fs::set_permissions(dir.path().join("2026-12-11.json"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(ConnTypes::default().get(dir.path(), owner, "2026-12-12"), None);
        // Another owner: not read.
        assert_eq!(ConnTypes::default().get(dir.path(), owner.wrapping_add(1), "2026-12-12"), None);
    }
}
