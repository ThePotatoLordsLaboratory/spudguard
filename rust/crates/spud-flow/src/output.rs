//! JSON-line encoding, the bounded output queue and the line sink trait.
//!
//! The detector projection carries exactly the six keys `flow_watch.py` reads. Counters are exact
//! unsigned JSON integers (no float rounding); addresses are always validated strings; the MAC is
//! lowercase colon-separated (all-zero when absent, for compatibility).

use crate::error::FlowError;
use crate::model::{FlowRecord, format_mac};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Comparison of retained record projections with one selected IPS observation.
pub mod case_lookup;
pub mod case_sweeps;

/// Default cap on one record file, in bytes (64 MiB).
pub const DEFAULT_MAX_RECORD_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Smallest accepted cap on one record file, in bytes (1 MiB).
pub const MIN_MAX_RECORD_FILE_BYTES: u64 = 1024 * 1024;
/// Largest accepted cap on one record file, in bytes (4 GiB).
pub const MAX_MAX_RECORD_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default number of rotated record files kept beside the current one.
pub const DEFAULT_KEEP_ROTATED_FILES: usize = 4;
/// Largest accepted number of rotated files kept.
pub const MAX_KEEP_ROTATED_FILES: usize = 16;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DetectorLine<'a> {
    src_addr: String,
    dst_addr: String,
    dst_port: u16,
    bytes: u64,
    proto: &'a str,
    src_mac: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FullLine<'a> {
    src_addr: String,
    dst_addr: String,
    src_port: u16,
    dst_port: u16,
    proto: &'a str,
    proto_num: u8,
    bytes: u64,
    packets: u64,
    src_mac: String,
    dst_mac: String,
    in_if: u32,
    out_if: u32,
    tcp_flags: u16,
    sequence_num: u32,
    observation_domain_id: u32,
    sampling_rate: u32,
    sampling_rate_ie: Option<u16>,
    scoped_sampling_interval: Option<u32>,
    sampler_address: String,
    time_received_ns: u64,
    time_flow_start_ns: u64,
    time_flow_end_ns: u64,
}

fn finish(mut bytes: Vec<u8>, max_line: usize) -> Result<Vec<u8>, FlowError> {
    bytes.push(b'\n');
    if bytes.len() > max_line {
        return Err(FlowError::Encode("line_too_long"));
    }
    Ok(bytes)
}

/// The detector projection: `src_addr`, `dst_addr`, `dst_port`, `bytes`, `proto`, `src_mac`, plus `\n`.
pub fn detector_line(r: &FlowRecord, max_line: usize) -> Result<Vec<u8>, FlowError> {
    let line = DetectorLine {
        src_addr: r.src_addr.to_string(),
        dst_addr: r.dst_addr.to_string(),
        dst_port: r.dst_port,
        bytes: r.bytes,
        proto: r.proto_name(),
        src_mac: format_mac(&r.src_mac),
    };
    let bytes = serde_json::to_vec(&line).map_err(|_| FlowError::Encode("encode_failed"))?;
    finish(bytes, max_line)
}

/// The detector fields plus optional metadata. `bytes` and `packets` are never scaled.
pub fn full_line(r: &FlowRecord, max_line: usize) -> Result<Vec<u8>, FlowError> {
    let scoped = match r.sampling.scoped {
        crate::model::ScopedRate::OneIn(n) => Some(n),
        _ => None,
    };
    let line = FullLine {
        src_addr: r.src_addr.to_string(),
        dst_addr: r.dst_addr.to_string(),
        src_port: r.src_port,
        dst_port: r.dst_port,
        proto: r.proto_name(),
        proto_num: r.proto,
        bytes: r.bytes,
        packets: r.packets,
        src_mac: format_mac(&r.src_mac),
        dst_mac: format_mac(&r.dst_mac),
        in_if: r.in_if,
        out_if: r.out_if,
        tcp_flags: r.tcp_flags,
        sequence_num: r.sequence_num,
        observation_domain_id: r.observation_domain_id,
        sampling_rate: r.sampling.compat_rate,
        sampling_rate_ie: r.sampling.compat_ie,
        scoped_sampling_interval: scoped,
        sampler_address: r.exporter.ip.to_string(),
        time_received_ns: r.received_ns,
        time_flow_start_ns: r.start_ns,
        time_flow_end_ns: r.end_ns,
    };
    let bytes = serde_json::to_vec(&line).map_err(|_| FlowError::Encode("encode_failed"))?;
    finish(bytes, max_line)
}

#[derive(Serialize)]
struct CountedLine<'a> {
    src_addr: String,
    dst_addr: String,
    src_port: u16,
    dst_port: u16,
    proto: &'a str,
    proto_num: u8,
    /// `null` when the record carried no byte count; never a stand-in zero.
    bytes: Option<u64>,
    bytes_basis: &'a str,
    packets: Option<u64>,
    packets_basis: &'a str,
    direction: &'a str,
    in_if: u32,
    out_if: u32,
    sequence_num: u32,
    observation_domain_id: u32,
    sampler_address: String,
    time_received_ns: u64,
    time_flow_start_ns: u64,
    time_flow_end_ns: u64,
}

/// A typed projection that keeps counter basis and direction explicit: `bytes` and `packets` are
/// `null` when unavailable and `*_basis` says `measured`, `parsed` or `unavailable`; `direction` is
/// `ingress`, `egress`, `missing` or `invalid`. It adds keys, so it is **not** accepted by consumers
/// that allow-list the [`full_line`] keys; the existing projections are unchanged.
pub fn counted_line(r: &FlowRecord, max_line: usize) -> Result<Vec<u8>, FlowError> {
    let line = CountedLine {
        src_addr: r.src_addr.to_string(),
        dst_addr: r.dst_addr.to_string(),
        src_port: r.src_port,
        dst_port: r.dst_port,
        proto: r.proto_name(),
        proto_num: r.proto,
        bytes: r.byte_count.value(),
        bytes_basis: r.byte_count.basis(),
        packets: r.packet_count.value(),
        packets_basis: r.packet_count.basis(),
        direction: r.direction.label(),
        in_if: r.in_if,
        out_if: r.out_if,
        sequence_num: r.sequence_num,
        observation_domain_id: r.observation_domain_id,
        sampler_address: r.exporter.ip.to_string(),
        time_received_ns: r.received_ns,
        time_flow_start_ns: r.start_ns,
        time_flow_end_ns: r.end_ns,
    };
    let bytes = serde_json::to_vec(&line).map_err(|_| FlowError::Encode("encode_failed"))?;
    finish(bytes, max_line)
}

/// Bounded FIFO of encoded lines. A full queue drops the **newest** line and counts it.
#[derive(Debug)]
pub struct OutputQueue {
    lines: VecDeque<Vec<u8>>,
    bytes: usize,
    max_records: usize,
    max_bytes: usize,
    dropped: u64,
}

impl OutputQueue {
    /// New queue with record and byte caps.
    pub fn new(max_records: usize, max_bytes: usize) -> Self {
        OutputQueue { lines: VecDeque::new(), bytes: 0, max_records, max_bytes, dropped: 0 }
    }

    /// Enqueue; `false` (and counted) when either cap would be exceeded.
    pub fn push(&mut self, line: Vec<u8>) -> bool {
        if self.lines.len() >= self.max_records || self.bytes.saturating_add(line.len()) > self.max_bytes {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.bytes += line.len();
        self.lines.push_back(line);
        true
    }

    /// Oldest line.
    pub fn pop(&mut self) -> Option<Vec<u8>> {
        let l = self.lines.pop_front()?;
        self.bytes = self.bytes.saturating_sub(l.len());
        Some(l)
    }

    /// Queued lines.
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// Queued bytes.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Lines dropped because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// Destination for encoded lines. Implementations must write the whole line or fail.
pub trait LineSink {
    /// Write one complete line (already newline-terminated).
    fn write_line(&mut self, line: &[u8]) -> std::io::Result<()>;
    /// Flush buffered output.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Optional record-file counters for the health file.
pub trait RecordSinkMeta {
    /// Bytes in the file currently being appended to.
    fn bytes_current(&self) -> u64 {
        0
    }
    /// Rotations performed since open.
    fn rotations(&self) -> u64 {
        0
    }
}

/// A [`LineSink`] over any [`Write`], using `write_all` semantics.
pub struct WriteSink<W: Write>(pub W);

impl<W: Write> LineSink for WriteSink<W> {
    fn write_line(&mut self, line: &[u8]) -> std::io::Result<()> {
        self.0.write_all(line)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl<W: Write> RecordSinkMeta for WriteSink<W> {}

/// Whether the append-only file just opened at `path` (its metadata `opened`) ends inside a line: a
/// write that a full disk or a lost machine cut short. The next line written must not join it. The
/// name must still be the file opened; a file that cannot be looked at counts as whole.
pub(crate) fn ends_mid_line(path: &Path, opened: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::{FileExt, MetadataExt};
    let Some(at) = opened.len().checked_sub(1) else { return false };
    let Ok(file) = spud_store::fs::open_regular_reader(path) else { return false };
    let same = file.metadata().is_ok_and(|m| (m.dev(), m.ino()) == (opened.dev(), opened.ino()));
    let mut last = [0u8; 1];
    same && file.read_exact_at(&mut last, at).is_ok() && last != *b"\n"
}

/// `line`, after a line end when the file it goes to ends inside a line. One buffer, so that the
/// line end and the line are one write.
pub(crate) fn line_after(torn: bool, line: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if torn { [b"\n".as_slice(), line].concat().into() } else { line.into() }
}

/// Bounded, rotating, owner-only JSON-lines record file implementing [`LineSink`].
///
/// A line is appended whole: the cap is checked before each line, so a record is never split. A file
/// that ends inside a line (an earlier run was cut off) gets a line end before the first new line.
#[derive(Debug)]
pub struct RotatingRecordFile {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    file: Option<spud_store::fs::PrivateAppend>,
    bytes: u64,
    rotations: u64,
    failed: bool,
    /// The file ends inside a line an earlier run was cut off in.
    torn: bool,
}

impl RotatingRecordFile {
    /// Open (or create) the record file `0600`. `max_bytes` and `keep` must already be in range.
    pub fn open(path: &Path, max_bytes: u64, keep: usize) -> Result<Self, FlowError> {
        if !(MIN_MAX_RECORD_FILE_BYTES..=MAX_MAX_RECORD_FILE_BYTES).contains(&max_bytes)
            || !(1..=MAX_KEEP_ROTATED_FILES).contains(&keep)
        {
            return Err(FlowError::Config("record_file_limit_out_of_range"));
        }
        let file = spud_store::fs::open_private_append(path).map_err(|_| FlowError::Config("output_open_failed"))?;
        let meta = file.metadata().map_err(|_| FlowError::Config("output_open_failed"))?;
        let (bytes, torn) = (meta.len(), ends_mid_line(path, &meta));
        Ok(RotatingRecordFile { path: path.to_path_buf(), max_bytes, keep, file: Some(file), bytes, rotations: 0, failed: false, torn })
    }

    fn rotate(&mut self) -> Result<(), FlowError> {
        self.file = None;
        let dir = self.path.parent().ok_or(FlowError::Output("record_file_rotate_failed"))?;
        let oldest = rotated_path(&self.path, self.keep)?;
        match std::fs::remove_file(&oldest) {
            Ok(()) => {}
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(FlowError::Output("record_file_rotate_failed")),
        }
        for index in (1..self.keep).rev() {
            let from = rotated_path(&self.path, index)?;
            let to = rotated_path(&self.path, index + 1)?;
            match std::fs::rename(&from, &to) {
                Ok(()) => {}
                Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(FlowError::Output("record_file_rotate_failed")),
            }
        }
        let first = rotated_path(&self.path, 1)?;
        std::fs::rename(&self.path, &first).map_err(|_| FlowError::Output("record_file_rotate_failed"))?;
        spud_store::fs::sync_dir(dir).map_err(|_| FlowError::Output("record_file_rotate_failed"))?;
        let file = spud_store::fs::open_private_append(&self.path).map_err(|_| FlowError::Output("record_file_reopen_failed"))?;
        self.file = Some(file);
        self.bytes = 0;
        self.torn = false;
        self.rotations = self.rotations.saturating_add(1);
        Ok(())
    }
}

fn rotated_path(path: &Path, index: usize) -> Result<PathBuf, FlowError> {
    let name = path.file_name().ok_or(FlowError::Output("record_file_rotate_failed"))?;
    let mut rotated = name.to_os_string();
    rotated.push(format!(".{index}"));
    Ok(path.with_file_name(rotated))
}

impl LineSink for RotatingRecordFile {
    fn write_line(&mut self, line: &[u8]) -> std::io::Result<()> {
        if self.failed {
            return Err(std::io::Error::other("record_sink_failed"));
        }
        let len = u64::try_from(line.len()).map_err(|_| std::io::Error::other("record_line_too_long"))?;
        if len > self.max_bytes {
            self.failed = true;
            return Err(std::io::Error::other("record_line_too_long"));
        }
        let needed = len.saturating_add(u64::from(self.torn));
        if self.bytes > 0 && self.bytes.saturating_add(needed) > self.max_bytes && self.rotate().is_err() {
            self.failed = true;
            return Err(std::io::Error::other("record_file_rotate_failed"));
        }
        let Some(file) = self.file.as_mut() else {
            self.failed = true;
            return Err(std::io::Error::other("record_sink_failed"));
        };
        file.write_all(&line_after(self.torn, line)).map_err(|_| std::io::Error::other("record_write_failed"))?;
        self.bytes = self.bytes.saturating_add(len).saturating_add(u64::from(self.torn));
        self.torn = false;
        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(file) = self.file.as_mut() {
            file.flush().map_err(|_| std::io::Error::other("record_flush_failed"))?;
        }
        Ok(())
    }
}

impl RecordSinkMeta for RotatingRecordFile {
    fn bytes_current(&self) -> u64 {
        self.bytes
    }

    fn rotations(&self) -> u64 {
        self.rotations
    }
}

impl Drop for RotatingRecordFile {
    fn drop(&mut self) {
        if let Some(file) = &self.file {
            let _ = file.sync_all();
        }
    }
}

/// Open an append-only `0600` output file through `spud-store` (refuses symlinks and unsafe
/// parents). The caller chooses the path; nothing is opened until this is called.
pub fn open_private_output(path: &std::path::Path) -> Result<WriteSink<spud_store::fs::PrivateAppend>, FlowError> {
    spud_store::fs::open_private_append(path)
        .map(WriteSink)
        .map_err(|_| FlowError::Config("output_open_failed"))
}

/// Mode the shared output directory must have, exactly: set-group-id, owner `rwx`, group `r-x`,
/// nothing for others (the same arrangement as `spud-feedsd`'s output directory).
pub const SHARED_OUTPUT_DIR_MODE: u32 = 0o2750;
/// Mode every file this service writes in the shared output directory has, exactly.
pub const SHARED_OUTPUT_FILE_MODE: u32 = 0o640;

/// What [`check_shared_output_dir`] found: a real directory owned by this account, mode exactly
/// [`SHARED_OUTPUT_DIR_MODE`]. `gid` is the group the installer gave it (the manager's group); this
/// service never chooses, creates or looks up that group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedOutputDir {
    /// The configured directory.
    pub path: PathBuf,
    /// Owner (always this account).
    pub uid: u32,
    /// The directory's group; files created in it get this group from the set-group-id bit.
    pub gid: u32,
    /// Permission bits, including the set-group-id bit (always [`SHARED_OUTPUT_DIR_MODE`]).
    pub mode: u32,
    dev: u64,
    ino: u64,
}

/// Check the shared output directory with `lstat` only: it must exist, not be a symbolic link,
/// be a directory owned by this account, and have mode exactly `2750`. Each refusal has its own
/// code.
pub fn check_shared_output_dir(path: &Path) -> Result<SharedOutputDir, FlowError> {
    use std::os::unix::fs::MetadataExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {
            return Err(FlowError::Config("shared_output_dir_missing"));
        }
        Err(_) => return Err(FlowError::Config("shared_output_dir_unreadable")),
    };
    if meta.file_type().is_symlink() {
        return Err(FlowError::Config("shared_output_dir_symlink"));
    }
    if !meta.is_dir() {
        return Err(FlowError::Config("shared_output_dir_not_directory"));
    }
    if meta.uid() != spud_store::fs::current_uid() {
        return Err(FlowError::Config("shared_output_dir_wrong_owner"));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(FlowError::Config("shared_output_dir_group_writable"));
    }
    if mode != SHARED_OUTPUT_DIR_MODE {
        return Err(FlowError::Config("shared_output_dir_mode"));
    }
    Ok(SharedOutputDir { path: path.to_path_buf(), uid: meta.uid(), gid: meta.gid(), mode, dev: meta.dev(), ino: meta.ino() })
}

impl SharedOutputDir {
    /// Refuse when this directory is one of `private_dirs` or lies inside one of them, compared by
    /// device and inode of each of its ancestors (so a differently spelled path is caught too).
    /// A private directory that does not exist yet is skipped; its own check refuses it later.
    pub fn check_outside(&self, private_dirs: &[&Path]) -> Result<(), FlowError> {
        use std::os::unix::fs::MetadataExt;
        let mut private = Vec::new();
        for dir in private_dirs {
            if let Ok(meta) = std::fs::metadata(dir) {
                private.push((meta.dev(), meta.ino()));
            }
        }
        if private.contains(&(self.dev, self.ino)) {
            return Err(FlowError::Config("shared_output_dir_inside_state_dir"));
        }
        for ancestor in self.path.ancestors().skip(1) {
            if let Ok(meta) = std::fs::metadata(ancestor)
                && private.contains(&(meta.dev(), meta.ino()))
            {
                return Err(FlowError::Config("shared_output_dir_inside_state_dir"));
            }
        }
        Ok(())
    }

    /// Check one existing file in this directory (from `lstat`): a single-link regular file owned
    /// by this account, with this directory's group and mode exactly `0640`.
    pub fn check_file(&self, meta: &std::fs::Metadata) -> Result<(), FlowError> {
        use std::os::unix::fs::MetadataExt;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() != 1 {
            return Err(FlowError::Config("shared_output_file_unsafe"));
        }
        if meta.uid() != self.uid {
            return Err(FlowError::Config("shared_output_file_wrong_owner"));
        }
        let mode = meta.mode() & 0o7777;
        if mode & 0o022 != 0 {
            return Err(FlowError::Config("shared_output_file_group_writable"));
        }
        if mode != SHARED_OUTPUT_FILE_MODE {
            return Err(FlowError::Config("shared_output_file_mode"));
        }
        if meta.gid() != self.gid {
            return Err(FlowError::Config("shared_output_file_wrong_group"));
        }
        Ok(())
    }

    /// Re-check that this directory still exists at the same `(dev, ino, gid)` with mode `2750`.
    pub fn check_same(&self) -> Result<(), FlowError> {
        let cur = check_shared_output_dir(&self.path)?;
        if (cur.dev, cur.ino, cur.gid) != (self.dev, self.ino, self.gid) {
            return Err(FlowError::Config("shared_output_dir_changed"));
        }
        Ok(())
    }

    /// Check `path` if it exists (`lstat` only). `Ok(false)` when there is nothing there.
    pub fn check_existing(&self, path: &Path) -> Result<bool, FlowError> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => self.check_file(&meta).map(|()| true),
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(FlowError::Config("shared_output_file_unsafe")),
        }
    }

    /// Open `path` (a file directly in this directory) for appending. An existing file must pass
    /// [`Self::check_file`] and still be the same inode once open. A missing file is created with
    /// `O_CREAT|O_EXCL` (which never follows a symbolic link), then set to exactly `0640` whatever
    /// the umask; its group comes from the directory's set-group-id bit and is checked, never
    /// changed. The directory is synced after a create.
    pub fn open_append(&self, path: &Path) -> Result<std::fs::File, FlowError> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        if path.parent() != Some(self.path.as_path()) {
            return Err(FlowError::Config("shared_output_file_outside_dir"));
        }
        let file = match std::fs::symlink_metadata(path) {
            Ok(before) => {
                self.check_file(&before)?;
                let file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(path)
                    .map_err(|_| FlowError::Config("output_open_failed"))?;
                let opened = file.metadata().map_err(|_| FlowError::Config("output_open_failed"))?;
                if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) {
                    return Err(FlowError::Config("shared_output_file_unsafe"));
                }
                file
            }
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {
                let file = std::fs::OpenOptions::new()
                    .append(true)
                    .create_new(true)
                    .mode(SHARED_OUTPUT_FILE_MODE)
                    .open(path)
                    .map_err(|_| FlowError::Config("output_open_failed"))?;
                file.set_permissions(std::fs::Permissions::from_mode(SHARED_OUTPUT_FILE_MODE))
                    .map_err(|_| FlowError::Config("output_open_failed"))?;
                spud_store::fs::sync_dir(&self.path).map_err(|_| FlowError::Config("output_open_failed"))?;
                file
            }
            Err(_) => return Err(FlowError::Config("output_open_failed")),
        };
        self.check_file(&file.metadata().map_err(|_| FlowError::Config("output_open_failed"))?)?;
        Ok(file)
    }
}

/// An append-only output descriptor: the owner-only kind (`0600`, through `spud-store`) or the
/// group-readable kind in a [`SharedOutputDir`] (`0640`).
#[derive(Debug)]
pub enum OutputFile {
    /// Owner-only file in a private directory.
    Private(spud_store::fs::PrivateAppend),
    /// Group-readable file in the shared output directory.
    Shared(std::fs::File),
}

impl OutputFile {
    /// Ask the kernel to persist what was written.
    pub fn sync_all(&self) -> std::io::Result<()> {
        match self {
            OutputFile::Private(file) => file.sync_all(),
            OutputFile::Shared(file) => file.sync_all(),
        }
    }
}

impl Write for OutputFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            OutputFile::Private(file) => file.write(buf),
            OutputFile::Shared(file) => file.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            OutputFile::Private(file) => file.flush(),
            OutputFile::Shared(file) => file.flush(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use crate::model::{ExporterId, FlowRecord, SamplingMeta, TimeQuality, Version};

    pub(crate) fn record() -> FlowRecord {
        FlowRecord {
            exporter: ExporterId { ip: "192.0.2.1".parse().unwrap(), port: 2055 },
            version: Version::Ipfix,
            observation_domain_id: 7,
            sequence_num: 9,
            src_addr: "198.51.100.10".parse().unwrap(),
            dst_addr: "203.0.113.20".parse().unwrap(),
            src_port: 12345,
            dst_port: 443,
            proto: 6,
            bytes: 1000,
            packets: 10,
            byte_count: crate::model::Counter::Measured(1000),
            packet_count: crate::model::Counter::Measured(10),
            direction: crate::model::FlowDirection::Missing,
            src_mac: [2, 0, 0, 0, 0, 1],
            dst_mac: [0; 6],
            in_if: 0,
            out_if: 0,
            tcp_flags: 0,
            start_ns: 1,
            end_ns: 2,
            time_quality: TimeQuality::ExportTime,
            received_ns: 3,
            sampling: SamplingMeta::UNKNOWN,
        }
    }

}

#[cfg(test)]
mod tests {
    use super::tests_support::record;
    use super::*;
    use crate::model::SamplingMeta;

    #[test]
    fn detector_projection_is_exactly_six_keys() {
        let line = detector_line(&record(), 16384).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&line).unwrap();
        let obj = v.as_object().unwrap();
        assert_eq!(obj.len(), 6);
        assert_eq!(obj["src_addr"], "198.51.100.10");
        assert_eq!(obj["dst_addr"], "203.0.113.20");
        assert_eq!(obj["dst_port"], 443);
        assert_eq!(obj["bytes"], 1000);
        assert_eq!(obj["proto"], "TCP");
        assert_eq!(obj["src_mac"], "02:00:00:00:00:01");
        assert_eq!(line.last(), Some(&b'\n'));
    }

    #[test]
    fn counters_stay_exact_beyond_2_pow_53() {
        let mut r = record();
        r.bytes = u64::MAX;
        let line = detector_line(&r, 16384).unwrap();
        assert!(String::from_utf8(line.clone()).unwrap().contains("18446744073709551615"));
        let v: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(v["bytes"].as_u64(), Some(u64::MAX));
    }

    #[test]
    fn full_line_does_not_scale_counters() {
        let mut r = record();
        r.sampling = SamplingMeta { compat_rate: 100, compat_ie: Some(34), scoped: crate::model::ScopedRate::OneIn(100) };
        let line = full_line(&r, 16384).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(v["bytes"], 1000);
        assert_eq!(v["packets"], 10);
        assert_eq!(v["sampling_rate"], 100);
        assert_eq!(v["scoped_sampling_interval"], 100);
        assert_eq!(v["sampler_address"], "192.0.2.1");
    }

    #[test]
    fn line_cap_enforced() {
        assert_eq!(detector_line(&record(), 20).unwrap_err().code(), "line_too_long");
    }

    #[test]
    fn queue_drops_newest_on_either_cap() {
        let mut q = OutputQueue::new(2, 100);
        assert!(q.push(vec![0; 10]));
        assert!(q.push(vec![1; 10]));
        assert!(!q.push(vec![2; 10]), "record cap");
        assert_eq!(q.dropped(), 1);
        assert_eq!(q.pop().unwrap()[0], 0, "oldest first");
        let mut b = OutputQueue::new(10, 25);
        assert!(b.push(vec![0; 20]));
        assert!(!b.push(vec![0; 10]), "byte cap");
        assert_eq!((b.len(), b.bytes()), (1, 20));
        b.pop();
        assert!(b.is_empty());
        assert_eq!(b.bytes(), 0);
    }

    #[test]
    fn write_sink_writes_whole_lines() {
        let mut s = WriteSink(Vec::new());
        s.write_line(b"abc\n").unwrap();
        s.flush().unwrap();
        assert_eq!(s.0, b"abc\n");
    }
}
