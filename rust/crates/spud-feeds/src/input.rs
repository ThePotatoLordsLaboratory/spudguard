//! Reads one file of recorded lines, append-only, read-only, bounded.
//!
//! A recorded file holds one received message per line (see [`crate::record`]). The reader keeps its
//! place as (device, inode, offset) plus a count of lines read, and only the caller decides when
//! that place is durable: it writes the events first, syncs them, then saves the place
//! ([`crate::state`]). After a crash the same lines are read again and, because the line count
//! (which numbers recorded gateway messages) is saved with the offset, they produce the same
//! events byte for byte.
//!
//! * An unfinished last line is left for the next poll.
//! * A line longer than the limit is skipped to its newline and counted, never cut.
//! * A file replaced at the path is read to its end first, then the new file from its start.
//!   An unfinished line at the end of a replaced file is counted and dropped.
//! * A file that became shorter than the offset was truncated: counted, read again from the start.
//! * A file replaced while the program was stopped is read from its start and counted; the tail
//!   of the old file is not read (it is no longer at the path).

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Bytes read from the file per read call.
const CHUNK: usize = 64 * 1024;

/// Where reading continues. Saved in the state file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub dev: u64,
    pub ino: u64,
    pub offset: u64,
    /// True while inside an over-long line that is being skipped.
    pub discarding: bool,
    /// Lines read from this input since it was first followed, over every file.
    pub lines: u64,
}

/// One complete line, without its newline, or a skipped over-long one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    Text(Vec<u8>),
    TooLong,
}

/// Events the reader counts for the health record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ReaderCounts {
    pub files_followed: u64,
    pub truncated: u64,
    pub replaced_while_stopped: u64,
    pub unfinished_last_lines: u64,
}

pub struct Reader {
    path: PathBuf,
    max_line: usize,
    file: Option<File>,
    pos: Position,
    resume: Option<Position>,
    counts: ReaderCounts,
}

fn open_regular(path: &Path) -> std::io::Result<(File, std::fs::Metadata)> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("input_not_regular_file"));
    }
    Ok((file, meta))
}

impl Reader {
    /// A reader that resumes at `saved` if the file at `path` is still the same file.
    pub fn new(path: &Path, max_line: usize, saved: Option<Position>) -> Self {
        Reader { path: path.to_owned(), max_line, file: None, pos: saved.unwrap_or_default(), resume: saved, counts: ReaderCounts::default() }
    }

    pub fn position(&self) -> Position {
        self.pos
    }

    pub fn counts(&self) -> ReaderCounts {
        self.counts
    }

    pub fn is_open(&self) -> bool {
        self.file.is_some()
    }

    fn open_at_path(&mut self) -> std::io::Result<bool> {
        let (file, meta) = match open_regular(&self.path) {
            Ok(v) => v,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let lines = self.pos.lines;
        match self.resume.take() {
            Some(saved) if saved.dev == meta.dev() && saved.ino == meta.ino() => self.pos = saved,
            Some(saved) => {
                if saved.offset > 0 || saved.discarding {
                    self.counts.replaced_while_stopped += 1;
                }
                self.pos = Position { dev: meta.dev(), ino: meta.ino(), offset: 0, discarding: false, lines };
            }
            None => self.pos = Position { dev: meta.dev(), ino: meta.ino(), offset: 0, discarding: false, lines },
        }
        self.counts.files_followed += 1;
        self.file = Some(file);
        Ok(true)
    }

    /// Whether the path now names a different file (or none).
    fn path_replaced(&self) -> bool {
        match std::fs::symlink_metadata(&self.path) {
            Ok(m) => m.dev() != self.pos.dev || m.ino() != self.pos.ino,
            Err(_) => true,
        }
    }

    /// Read up to `max_lines` complete lines and about `max_bytes` bytes. Moves the in-memory
    /// position only; nothing is saved.
    pub fn poll(&mut self, max_lines: usize, max_bytes: usize) -> std::io::Result<Vec<Line>> {
        self.poll_with(max_lines, max_bytes, || {})
    }

    /// `after_read` runs between reading and deciding (for the test of that gap).
    fn poll_with(&mut self, max_lines: usize, max_bytes: usize, after_read: impl FnOnce()) -> std::io::Result<Vec<Line>> {
        if self.file.is_none() && !self.open_at_path()? {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        // Looked at before reading: what was written before the replacement is then in this read.
        // A replacement seen only afterwards could hide lines written in between.
        let replaced = self.path_replaced();
        let read = self.read_lines(&mut out, max_lines, max_bytes)?;
        after_read();
        if out.is_empty() && read.at_end && replaced {
            if read.unfinished {
                self.counts.unfinished_last_lines += 1;
            }
            self.file = None;
            self.pos.discarding = false;
            self.open_at_path()?;
        }
        Ok(out)
    }

    fn read_lines(&mut self, out: &mut Vec<Line>, max_lines: usize, max_bytes: usize) -> std::io::Result<ReadEnd> {
        let Some(file) = self.file.as_ref() else { return Ok(ReadEnd { at_end: true, unfinished: false }) };
        let size = file.metadata()?.len();
        if size < self.pos.offset {
            self.counts.truncated += 1;
            self.pos.offset = 0;
            self.pos.discarding = false;
        }
        let mut chunk = vec![0u8; CHUNK];
        let mut line: Vec<u8> = Vec::new();
        let mut line_start = self.pos.offset;
        let mut cursor = self.pos.offset;
        let mut consumed = 0usize;
        loop {
            if out.len() >= max_lines || consumed >= max_bytes {
                return Ok(ReadEnd { at_end: false, unfinished: false });
            }
            let n = match file.read_at(&mut chunk, cursor) {
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if n == 0 {
                // An unfinished line stays unread until its newline arrives.
                // Discarded bytes have already advanced line_start, even when
                // the terminating newline has yet to arrive.
                return Ok(ReadEnd { at_end: true, unfinished: self.pos.discarding || cursor > line_start });
            }
            let data = chunk.get(..n).unwrap_or(&[]);
            let mut i = 0;
            while i < data.len() {
                let rest = data.get(i..).unwrap_or(&[]);
                match rest.iter().position(|b| *b == b'\n') {
                    Some(nl) => {
                        let piece = rest.get(..nl).unwrap_or(&[]);
                        let end = cursor + (i + nl + 1) as u64;
                        if self.pos.discarding {
                            self.pos.discarding = false;
                        } else if line.len() + piece.len() > self.max_line {
                            out.push(Line::TooLong);
                            self.pos.lines += 1;
                        } else {
                            line.extend_from_slice(piece);
                            out.push(Line::Text(std::mem::take(&mut line)));
                            self.pos.lines += 1;
                        }
                        line.clear();
                        consumed += (end - line_start) as usize;
                        self.pos.offset = end;
                        line_start = end;
                        i += nl + 1;
                        if out.len() >= max_lines || consumed >= max_bytes {
                            return Ok(ReadEnd { at_end: false, unfinished: false });
                        }
                    }
                    None => {
                        if !self.pos.discarding {
                            if line.len() + rest.len() > self.max_line {
                                // Too long already: count it now and skip to its newline.
                                out.push(Line::TooLong);
                                self.pos.lines += 1;
                                self.pos.discarding = true;
                                line.clear();
                            } else {
                                line.extend_from_slice(rest);
                            }
                        }
                        i = data.len();
                    }
                }
            }
            cursor += n as u64;
            if self.pos.discarding {
                // Skipped bytes are consumed: the place moves with them.
                consumed += (cursor - line_start) as usize;
                self.pos.offset = cursor;
                line_start = cursor;
            }
        }
    }
}

struct ReadEnd {
    at_end: bool,
    unfinished: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn texts(lines: &[Line]) -> Vec<String> {
        lines
            .iter()
            .map(|l| match l {
                Line::Text(t) => String::from_utf8(t.clone()).unwrap(),
                Line::TooLong => "<long>".into(),
            })
            .collect()
    }

    #[test]
    fn partial_lines_wait_and_long_lines_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("in");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(b"one\ntw").unwrap();
        let mut r = Reader::new(&path, 8, None);
        assert_eq!(texts(&r.poll(10, 1 << 20).unwrap()), ["one"]);
        assert_eq!(r.position().offset, 4);
        f.write_all(b"o\n0123456789abcdef\nthree\n").unwrap();
        assert_eq!(texts(&r.poll(10, 1 << 20).unwrap()), ["two", "<long>", "three"]);
        assert_eq!(r.position().lines, 4);
        // A long line still being written is counted once and skipped to its end.
        f.write_all(b"0123456789").unwrap();
        assert_eq!(texts(&r.poll(10, 1 << 20).unwrap()), ["<long>"]);
        assert!(r.position().discarding);
        f.write_all(b"more\nfour\n").unwrap();
        assert_eq!(texts(&r.poll(10, 1 << 20).unwrap()), ["four"]);
        assert_eq!(r.position().lines, 6);
    }

    #[test]
    fn replacing_a_discarded_tail_counts_one_unfinished_line() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir()?;
        let path = dir.path().join("in");
        std::fs::write(&path, vec![b'x'; CHUNK + 1])?;
        let mut reader = Reader::new(&path, CHUNK, None);
        assert_eq!(reader.poll(1, CHUNK)?, [Line::TooLong]);
        assert!(reader.position().discarding);
        assert!(reader.poll(1, CHUNK)?.is_empty());
        assert_eq!(reader.counts().unfinished_last_lines, 0);

        std::fs::rename(&path, dir.path().join("old"))?;
        std::fs::write(&path, b"next\n")?;
        assert!(reader.poll(1, CHUNK)?.is_empty());
        assert_eq!(reader.poll(1, CHUNK)?, [Line::Text(b"next".to_vec())]);
        assert_eq!(reader.counts().unfinished_last_lines, 1);
        assert_eq!(reader.position().lines, 2);
        assert!(!reader.position().discarding);
        Ok(())
    }

    #[test]
    fn resume_replace_and_truncate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("in");
        std::fs::write(&path, b"a\nb\n").unwrap();
        let mut r = Reader::new(&path, 64, None);
        assert_eq!(texts(&r.poll(1, 1 << 20).unwrap()), ["a"]);
        let saved = r.position();
        let mut r = Reader::new(&path, 64, Some(saved));
        assert_eq!(texts(&r.poll(10, 1 << 20).unwrap()), ["b"]);
        // Replaced: the old file is finished, then the new one is read from its start.
        std::fs::rename(&path, dir.path().join("old")).unwrap();
        std::fs::write(&path, b"c\n").unwrap();
        assert!(r.poll(10, 1 << 20).unwrap().is_empty());
        assert_eq!(texts(&r.poll(10, 1 << 20).unwrap()), ["c"]);
        assert_eq!(r.position().lines, 3);
        // Truncated in place.
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(0).unwrap();
        assert!(r.poll(10, 1 << 20).unwrap().is_empty());
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"d\n").unwrap();
        assert_eq!(texts(&r.poll(10, 1 << 20).unwrap()), ["d"]);
        assert_eq!(r.counts().truncated, 1);
        // Replaced while stopped.
        let saved = r.position();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"e\n").unwrap();
        let mut r = Reader::new(&path, 64, Some(saved));
        assert_eq!(texts(&r.poll(10, 1 << 20).unwrap()), ["e"]);
        assert_eq!(r.counts().replaced_while_stopped, 1);
        assert_eq!(r.position().lines, 5);
    }

    /// Wave 15E: a line written and the file replaced between reading and looking is still read.
    #[test]
    fn wave15e_a_line_written_just_before_the_file_is_replaced_is_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("in");
        std::fs::write(&path, b"a\n").unwrap();
        let mut r = Reader::new(&path, 64, None);
        assert_eq!(texts(&r.poll(10, 1 << 20).unwrap()), ["a"]);
        let lines = r
            .poll_with(10, 1 << 20, || {
                std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"b\n").unwrap();
                std::fs::rename(&path, dir.path().join("old")).unwrap();
                std::fs::write(&path, b"c\n").unwrap();
            })
            .unwrap();
        assert!(lines.is_empty());
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.extend(texts(&r.poll(10, 1 << 20).unwrap()));
        }
        assert_eq!(seen, ["b", "c"]);
    }
}
