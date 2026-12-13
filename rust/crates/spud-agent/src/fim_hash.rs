//! A content hash that may take several collection turns (the extended file
//! watch, [`crate::fim_watch`]).
//!
//! A [`HashJob`] holds one open, no-follow descriptor of a regular file, the
//! file's metadata when it was opened, and a SHA-256 state. Each
//! [`HashJob::feed`] reads at most the bytes it is allowed, through a buffer
//! the caller owns and shares between jobs, so a job's memory does not depend
//! on the file's size. The hash is finished only when exactly the size seen at
//! opening has been read, nothing more can be read, and the descriptor's
//! metadata (size, times, link count, owner, mode) is what it was at opening;
//! anything else is [`Progress::Changed`] and the caller starts again.
use crate::fsutil::{self, OpenError, Stat};
use spud_store::fs::LeasedFile;
use std::{ffi::OsStr, io::Read, os::fd::BorrowedFd};

/// What one [`HashJob::feed`] reached.
#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    /// The whole file was read and did not change: the hash and the metadata.
    Done(String, Stat),
    /// The allowance ran out first; feed again later.
    More,
    /// The file changed under the read (its metadata, or its length).
    Changed,
    /// A read failed.
    Unreadable,
}

/// One file being hashed.
pub struct HashJob {
    file: LeasedFile,
    before: Stat,
    hasher: spud_proto::digest::Sha256Hasher,
    read: u64,
}

impl std::fmt::Debug for HashJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashJob").field("before", &self.before).field("read", &self.read).finish()
    }
}

impl HashJob {
    /// Open `name` under `dir` (no symlinks, regular files only).
    pub fn open(dir: BorrowedFd<'_>, name: &OsStr) -> Result<Self, OpenError> {
        let (file, before) = fsutil::open_regular_at(dir, name)?;
        Ok(Self { file, before, hasher: spud_proto::digest::Sha256Hasher::new(), read: 0 })
    }

    /// The file's metadata when it was opened.
    pub fn before(&self) -> &Stat {
        &self.before
    }

    /// Bytes hashed so far.
    pub fn read(&self) -> u64 {
        self.read
    }

    /// Bytes still to read.
    pub fn left(&self) -> u64 {
        self.before.size.saturating_sub(self.read)
    }

    /// Read and hash at most `allowance` bytes through `buf`. Returns what was
    /// reached and the bytes read (to charge to the caller's budgets).
    pub fn feed(&mut self, buf: &mut [u8], allowance: u64) -> (Progress, u64) {
        let mut used = 0u64;
        // A read interrupted by a signal is tried again, at most 3 times in a row.
        let mut interrupted = 0u8;
        while self.read < self.before.size && used < allowance {
            let want = (buf.len() as u64).min(allowance - used).min(self.before.size - self.read);
            let Some(slot) = buf.get_mut(..usize::try_from(want).unwrap_or(0)) else {
                return (Progress::Unreadable, used);
            };
            let n = match self.file.read(slot) {
                Ok(0) => return (Progress::Changed, used), // shorter than it was
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted && interrupted < 3 => {
                    interrupted += 1;
                    continue;
                }
                Err(_) => return (Progress::Unreadable, used),
            };
            interrupted = 0;
            self.hasher.update(slot.get(..n).unwrap_or_default());
            self.read = self.read.saturating_add(n as u64);
            used = used.saturating_add(n as u64);
        }
        let Ok(meta) = self.file.metadata() else { return (Progress::Unreadable, used) };
        if Stat::from_meta(&meta) != self.before {
            return (Progress::Changed, used);
        }
        if self.read < self.before.size {
            return (Progress::More, used);
        }
        // Nothing may follow the size seen at opening.
        let mut probe = [0u8; 1];
        match self.file.read(&mut probe) {
            Ok(0) => {}
            Ok(_) => return (Progress::Changed, used),
            Err(_) => return (Progress::Unreadable, used),
        }
        let hasher = std::mem::take(&mut self.hasher);
        (Progress::Done(hasher.finish().to_string(), self.before), used)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    #[test]
    fn a_hash_over_several_feeds_equals_the_whole_and_respects_each_allowance() {
        let dir = crate::state::testutil::tmpdir();
        let body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(dir.path().join("f"), &body).unwrap();
        let fd = fsutil::open_dir_path(dir.path()).unwrap();
        let mut job = HashJob::open(fd.as_fd(), OsStr::new("f")).unwrap();
        let mut buf = vec![0u8; 4096];
        let mut feeds = 0;
        let done = loop {
            let (p, n) = job.feed(&mut buf, 100_000);
            assert!(n <= 100_000);
            feeds += 1;
            match p {
                Progress::More => continue,
                Progress::Done(sha, st) => break (sha, st),
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(feeds, 3);
        assert_eq!(done.0, spud_proto::digest::sha256_hex(&body).to_string());
        assert_eq!(done.1.size, 300_000);
        // A zero allowance reads nothing and is not an end.
        let mut job = HashJob::open(fd.as_fd(), OsStr::new("f")).unwrap();
        assert_eq!(job.feed(&mut buf, 0), (Progress::More, 0));
    }

    #[test]
    fn a_file_that_grows_or_shrinks_under_the_hash_is_changed() {
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join("f");
        std::fs::write(&path, vec![1u8; 10_000]).unwrap();
        let fd = fsutil::open_dir_path(dir.path()).unwrap();
        let mut buf = vec![0u8; 1024];
        let mut job = HashJob::open(fd.as_fd(), OsStr::new("f")).unwrap();
        assert_eq!(job.feed(&mut buf, 4096).0, Progress::More);
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().set_len(20_000).unwrap();
        assert_eq!(job.feed(&mut buf, 1 << 20).0, Progress::Changed);
        let mut job = HashJob::open(fd.as_fd(), OsStr::new("f")).unwrap();
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(10).unwrap();
        assert_eq!(job.feed(&mut buf, 1 << 20).0, Progress::Changed);
    }
}
