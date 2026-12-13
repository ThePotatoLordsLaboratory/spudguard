//! The gateway's export file, its position, the consumer's acknowledgement file, and the
//! file-layer faults the tests inject.
//!
//! After any failure the export is a sequence of complete lines, each stored record appears
//! at most once, and none is skipped. Rotation never deletes a file before the consumer has
//! acknowledged every line in it; until then the exporter stops and says
//! `export_unacknowledged`.

use crate::{Error, Result, runtime::Manager};
use serde::{Deserialize, Serialize};
use spud_store::fs::{
    ModeRule, PrivateAppend, open_private_append, read_private_file_bounded, sync_dir, write_private_file_atomic,
};
use spud_wire::ids::DeviceId;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

pub(crate) const POSITION_NAME: &str = "export-position.json";
pub(crate) const EXPORT_NAME: &str = "export.jsonl";
/// Written by the consumer, read by the gateway. See [`ConsumerAck`].
pub const CONSUMER_ACK_NAME: &str = "consumer-ack.json";
const POSITION_SCHEMA: &str = "spudguard.gateway.export-position.v1";
/// Schema of [`ConsumerAck`].
pub const CONSUMER_ACK_SCHEMA: &str = "spudguard.gateway.consumer-ack.v1";

/// File operations a test can make fail. Production code never arms any.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultOp {
    /// An append to the export file. See [`Faults::fail_write_after`] for a partial write.
    Write,
    /// fsync of the export file.
    Sync,
    /// Cutting the export file back after a failed write.
    Truncate,
    /// Saving the export position.
    Position,
    /// A rename during rotation.
    Rename,
    /// Deleting the oldest rotated file.
    Remove,
    /// Opening a new export file after rotation.
    Open,
    /// The drain transaction (fails after one record, then rolls back).
    Drain,
    /// `accept()` on the listener.
    Accept,
}

#[derive(Debug)]
struct Plan {
    op: FaultOp,
    skip: u32,
    times: u32,
    partial: Option<usize>,
}

/// Injected failures for tests. Empty by default.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct Faults {
    plans: Mutex<Vec<Plan>>,
    fired: AtomicU64,
}

impl Faults {
    /// Let `skip` calls of `op` through, then fail the next `times`.
    pub fn fail(&self, op: FaultOp, skip: u32, times: u32) {
        if let Ok(mut plans) = self.plans.lock() {
            plans.push(Plan { op, skip, times, partial: None });
        }
    }
    /// The next export append writes only its first `bytes` bytes, then fails.
    pub fn fail_write_after(&self, bytes: usize) {
        if let Ok(mut plans) = self.plans.lock() {
            plans.push(Plan { op: FaultOp::Write, skip: 0, times: 1, partial: Some(bytes) });
        }
    }
    /// How many injected failures have fired.
    pub fn fired(&self) -> u64 {
        self.fired.load(Ordering::Relaxed)
    }
    /// Whether every armed failure has fired.
    pub fn spent(&self) -> bool {
        self.plans.lock().map(|plans| plans.iter().all(|p| p.times == 0)).unwrap_or(true)
    }
    /// `Some(partial)` when this call of `op` must fail; `partial` is the bytes to write first.
    fn take(&self, op: FaultOp) -> Option<Option<usize>> {
        let mut plans = self.plans.lock().ok()?;
        let plan = plans.iter_mut().find(|p| p.op == op && p.times > 0)?;
        if plan.skip > 0 {
            plan.skip -= 1;
            return None;
        }
        plan.times -= 1;
        self.fired.fetch_add(1, Ordering::Relaxed);
        Some(plan.partial)
    }
    pub(crate) fn hit(&self, op: FaultOp) -> bool {
        self.take(op).is_some()
    }
    fn check(&self, op: FaultOp, code: &'static str) -> Result<()> {
        if self.hit(op) { Err(Error::new(code)) } else { Ok(()) }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExportPosition {
    pub schema: String,
    pub rowid: u64,
}

pub fn load_export_position(dir: &Path) -> Result<ExportPosition> {
    let path = dir.join(POSITION_NAME);
    match read_private_file_bounded(&path, 4096, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => parse_export_position(&bytes),
        Err(spud_store::StoreError::Missing) => Ok(ExportPosition { schema: POSITION_SCHEMA.to_owned(), rowid: 0 }),
        Err(e) => Err(e.into()),
    }
}

pub fn parse_export_position(bytes: &[u8]) -> Result<ExportPosition> {
    let file: ExportPosition = serde_json::from_slice(bytes).map_err(|_| Error::new("export_position"))?;
    if file.schema != POSITION_SCHEMA {
        return Err(Error::new("export_position"));
    }
    Ok(file)
}

fn store_export_position(dir: &Path, rowid: u64) -> Result<()> {
    let file = ExportPosition { schema: POSITION_SCHEMA.to_owned(), rowid };
    let bytes = serde_json::to_vec(&file).map_err(|_| Error::new("export_position"))?;
    let _ = parse_export_position(&bytes)?;
    write_private_file_atomic(&dir.join(POSITION_NAME), &bytes).map_err(|_| Error::new("export_position"))?;
    spud_wire::meter::bump(spud_wire::meter::Meter::FileRewrites);
    Ok(())
}

/// What the consumer has durably taken from the export, per device and epoch: every line
/// with a sequence at or below `through`. The consumer writes this file atomically
/// (a temporary in the same directory, fsync, rename) as `consumer-ack.json` in the gateway's
/// state directory, owned by the gateway's account, mode 0600, at most 64 KiB:
///
/// ```json
/// {"schema":"spudguard.gateway.consumer-ack.v1",
///  "devices":[{"device":"<64 lowercase hex>","epoch":1,"through":42}]}
/// ```
///
/// Devices are unique and sorted, at most 64; `epoch` is at least 1 and `through` at least 0.
/// A value must never go down. The gateway never writes this file. Until it exists nothing
/// leaves the store and no export file is deleted.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConsumerAck {
    pub schema: String,
    pub devices: Vec<ConsumerDevice>,
}

/// One device in [`ConsumerAck`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConsumerDevice {
    pub device: String,
    pub epoch: i64,
    pub through: i64,
}

impl ConsumerAck {
    /// Whether the consumer has taken this device's line `seq` in `epoch`.
    pub fn covers(&self, device: &str, epoch: i64, seq: i64) -> bool {
        self.devices.iter().any(|d| d.device == device && d.epoch == epoch && seq <= d.through)
    }
    /// A device whose acknowledgement is lower than in `earlier`.
    pub(crate) fn regressed_from(&self, earlier: &Self) -> bool {
        earlier.devices.iter().any(|old| {
            !self.devices.iter().any(|new| new.device == old.device && new.epoch == old.epoch && new.through >= old.through)
        })
    }
}

/// The parser the gateway uses. Duplicate keys, unknown fields and unsorted devices are refused.
pub fn parse_consumer_ack(bytes: &[u8]) -> Result<ConsumerAck> {
    let limits = spud_proto::strict::Limits {
        max_bytes: 65_536,
        max_depth: 4,
        max_string_bytes: 128,
        max_container_items: 64,
        max_total_values: 1024,
        allow_floats: false,
    };
    let file: ConsumerAck = spud_proto::from_slice(bytes, &limits).map_err(|_| Error::new("consumer_ack_unreadable"))?;
    if file.schema != CONSUMER_ACK_SCHEMA || file.devices.len() > 64 {
        return Err(Error::new("consumer_ack_unreadable"));
    }
    let mut last: Option<&str> = None;
    for device in &file.devices {
        let parsed = DeviceId::parse(&device.device).map_err(|_| Error::new("consumer_ack_unreadable"))?;
        if parsed.to_string() != device.device
            || device.epoch < 1
            || device.through < 0
            || last.is_some_and(|prior| prior >= device.device.as_str())
        {
            return Err(Error::new("consumer_ack_unreadable"));
        }
        last = Some(device.device.as_str());
    }
    Ok(file)
}

/// Bytes a consumer writes. Checked with [`parse_consumer_ack`] first.
pub fn consumer_ack_bytes(file: &ConsumerAck) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(file).map_err(|_| Error::new("consumer_ack_unreadable"))?;
    let _ = parse_consumer_ack(&bytes)?;
    Ok(bytes)
}

/// `None` when the consumer has not written the file yet.
pub fn load_consumer_ack(dir: &Path) -> Result<Option<ConsumerAck>> {
    match read_private_file_bounded(&dir.join(CONSUMER_ACK_NAME), 65_536, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => parse_consumer_ack(&bytes).map(Some),
        Err(spud_store::StoreError::Missing) => Ok(None),
        Err(_) => Err(Error::new("consumer_ack_unreadable")),
    }
}

/// The acknowledgement a consumer running as account `owner` wrote into its own directory
/// (see [`crate::exchange`]). The same parser; the file must be owned by `owner`, writable by
/// nobody else, in a directory only `owner` can write. `None` when it does not exist yet.
pub fn load_shared_consumer_ack(path: &Path, owner: u32) -> Result<Option<ConsumerAck>> {
    match crate::exchange::read_shared(path, 65_536, owner) {
        Ok(Some(bytes)) => parse_consumer_ack(&bytes).map(Some),
        Ok(None) => Ok(None),
        Err(_) => Err(Error::new("consumer_ack_unreadable")),
    }
}

/// One export line, split back into the fields the file stores.
#[derive(Debug, PartialEq, Eq)]
pub struct ExportLine {
    pub device: String,
    pub epoch: i64,
    pub sequence: i64,
    pub source: String,
    pub record: Vec<u8>,
}

/// `{device,epoch,sequence,source,record}` with the stored record bytes embedded unchanged.
pub fn export_line(device: &str, epoch: i64, sequence: i64, source: &str, body: &[u8]) -> Result<Vec<u8>> {
    if DeviceId::parse(device).is_err() || !crate::gateway::known_source(source) {
        return Err(Error::new("export_line"));
    }
    if body.first() != Some(&b'{') || body.contains(&b'\n') || body.contains(&b'\r') {
        return Err(Error::new("export_line"));
    }
    let mut line = Vec::new();
    line.extend_from_slice(br#"{"device":""#);
    line.extend_from_slice(device.as_bytes());
    line.extend_from_slice(br#"","epoch":"#);
    line.extend_from_slice(epoch.to_string().as_bytes());
    line.extend_from_slice(br#","sequence":"#);
    line.extend_from_slice(sequence.to_string().as_bytes());
    line.extend_from_slice(br#","source":""#);
    line.extend_from_slice(source.as_bytes());
    line.extend_from_slice(br#"","record":"#);
    line.extend_from_slice(body);
    line.push(b'}');
    let _ = parse_export_line(&line)?;
    Ok(line)
}

pub fn parse_export_line(line: &[u8]) -> Result<ExportLine> {
    let text = std::str::from_utf8(line).map_err(|_| Error::new("export_line"))?;
    let rest = text.strip_prefix("{\"device\":\"").ok_or(Error::new("export_line"))?;
    let (device, rest) = rest.split_at_checked(64).ok_or(Error::new("export_line"))?;
    if DeviceId::parse(device).is_err() {
        return Err(Error::new("export_line"));
    }
    let rest = rest.strip_prefix("\",\"epoch\":").ok_or(Error::new("export_line"))?;
    let (epoch, rest) = take_i64(rest)?;
    let rest = rest.strip_prefix(",\"sequence\":").ok_or(Error::new("export_line"))?;
    let (sequence, rest) = take_i64(rest)?;
    let rest = rest.strip_prefix(",\"source\":\"").ok_or(Error::new("export_line"))?;
    let source_end = rest.find('"').ok_or(Error::new("export_line"))?;
    let (source, rest) = rest.split_at_checked(source_end).ok_or(Error::new("export_line"))?;
    if !crate::gateway::known_source(source) {
        return Err(Error::new("export_line"));
    }
    let rest = rest.strip_prefix("\",\"record\":").ok_or(Error::new("export_line"))?;
    if !rest.ends_with('}') || rest.len() < 2 {
        return Err(Error::new("export_line"));
    }
    let record = rest.split_at_checked(rest.len() - 1).ok_or(Error::new("export_line"))?.0.as_bytes().to_vec();
    if record.first() != Some(&b'{') {
        return Err(Error::new("export_line"));
    }
    Ok(ExportLine { device: device.to_owned(), epoch, sequence, source: source.to_owned(), record })
}

fn take_i64(text: &str) -> Result<(i64, &str)> {
    let bytes = text.as_bytes();
    let mut end = 0usize;
    if bytes.first() == Some(&b'-') {
        end = 1;
    }
    let digits_at = end;
    while bytes.get(end).is_some_and(|b| b.is_ascii_digit()) {
        end = end.saturating_add(1);
    }
    if end == digits_at {
        return Err(Error::new("export_line"));
    }
    let (num, rest) = text.split_at_checked(end).ok_or(Error::new("export_line"))?;
    let value = num.parse::<i64>().map_err(|_| Error::new("export_line"))?;
    Ok((value, rest))
}

pub(crate) struct WireRow {
    pub rowid: i64,
    pub device: String,
    pub epoch: i64,
    pub sequence: i64,
    pub source: String,
    pub body: Vec<u8>,
}

impl WireRow {
    fn line(&self) -> Result<Vec<u8>> {
        export_line(&self.device, self.epoch, self.sequence, &self.source, &self.body)
    }
}

/// What the exporter needs from the store, read under the manager lock in one short step.
pub(crate) struct ExportPlan {
    /// The row at the saved position, if it is still stored.
    at: Option<WireRow>,
    /// The last line of the export is a record that has already left the store.
    tail_drained: bool,
    /// Up to [`EXPORT_ROWS`] rows after the position, oldest first.
    next: Vec<WireRow>,
}

/// Size and inode of a rotated file whose lines were already checked against the consumer.
type FileKey = (u64, u64, u64);
/// Highest sequence per device and epoch in one file.
type Highest = BTreeMap<(String, i64), i64>;

/// The open export file: private to the gateway (`0600` in its state directory), or shared
/// for reading with the consumer's account (`0640` in the export directory).
enum ExportFile {
    Private(PrivateAppend),
    Shared(std::fs::File),
}

impl ExportFile {
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Private(file) => std::io::Write::write_all(file, bytes),
            Self::Shared(file) => std::io::Write::write_all(file, bytes),
        }
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        match self {
            Self::Private(file) => file.set_len(len),
            Self::Shared(file) => file.set_len(len),
        }
    }
    fn sync_all(&self) -> std::io::Result<()> {
        match self {
            Self::Private(file) => file.sync_all(),
            Self::Shared(file) => file.sync_all(),
        }
    }
}

/// The most `export_max_bytes` may be, and so the most an export file may hold: what one is read
/// back within. Not the setting itself: files made before it was lowered are larger.
pub(crate) const MAX_EXPORT_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) struct Exporter {
    dir: PathBuf,
    path: PathBuf,
    /// Export files live in a directory shared for reading with the consumer's account.
    shared: bool,
    max_bytes: u64,
    keep: usize,
    file: Option<ExportFile>,
    bytes: u64,
    position: u64,
    tail: Vec<u8>,
    /// Length and last line of the live file as of its last sync: what a failed append or
    /// sync cuts it back to.
    synced_bytes: u64,
    synced_tail: Vec<u8>,
    /// Digests of the last complete lines of the live file when it was last opened, oldest
    /// first, until the first pass checks them. Lines past the saved position may not have
    /// been synced before a crash; they are kept only if they are exactly the stored rows
    /// that follow the position, in order.
    recent: Option<Vec<[u8; 32]>>,
    faults: std::sync::Arc<Faults>,
    /// The oldest rotated file and the highest sequence per device and epoch in it.
    oldest: Option<(FileKey, Highest)>,
}

impl Exporter {
    /// `export_dir` is the shared export directory, or `None` for the state directory.
    pub(crate) fn open(
        dir: &Path,
        export_dir: Option<&Path>,
        max_bytes: u64,
        keep: usize,
        faults: std::sync::Arc<Faults>,
    ) -> Result<Self> {
        let mut this = Self {
            dir: dir.to_path_buf(),
            path: export_dir.unwrap_or(dir).join(EXPORT_NAME),
            shared: export_dir.is_some(),
            max_bytes,
            keep,
            file: None,
            bytes: 0,
            position: load_export_position(dir)?.rowid,
            tail: Vec::new(),
            synced_bytes: 0,
            synced_tail: Vec::new(),
            recent: None,
            faults,
            oldest: None,
        };
        this.reopen()?;
        Ok(this)
    }

    /// Open the live file, cut any incomplete last line, and take the last complete line as
    /// the tail. Right after a rotation the live file is empty and the tail is in `.1`.
    fn reopen(&mut self) -> Result<()> {
        self.file = None;
        let raw = read_or_empty(&self.path, MAX_EXPORT_BYTES, self.shared)?;
        let (keep_len, mut tail) = complete_tail(&raw);
        if self.faults.hit(FaultOp::Open) {
            return Err(Error::new("export_open"));
        }
        let file = self.open_append()?;
        if u64::try_from(raw.len()).unwrap_or(u64::MAX) != keep_len {
            file.set_len(keep_len).map_err(|_| Error::new("export_truncate"))?;
            file.sync_all().map_err(|_| Error::new("export_sync"))?;
        }
        let recent = recent_lines(raw.get(..usize::try_from(keep_len).unwrap_or(0)).unwrap_or(&[]));
        if keep_len == 0 {
            let older = read_or_empty(&rotated_path(&self.path, 1)?, MAX_EXPORT_BYTES, self.shared)?;
            tail = complete_tail(&older).1;
        }
        self.file = Some(file);
        self.bytes = keep_len;
        self.synced_bytes = keep_len;
        self.synced_tail = tail.clone();
        self.tail = tail;
        self.recent = Some(recent);
        Ok(())
    }

    pub(crate) fn position(&self) -> u64 {
        self.position
    }

    fn open_append(&self) -> Result<ExportFile> {
        if self.shared {
            crate::exchange::open_shared_append(&self.path).map(ExportFile::Shared).map_err(|_| Error::new("export_open"))
        } else {
            open_private_append(&self.path).map(ExportFile::Private).map_err(|_| Error::new("export_open"))
        }
    }

    /// Read what the next [`Exporter::apply`] needs. Cheap: two indexed reads and at most 64 rows.
    pub(crate) fn plan(&self, manager: &Manager) -> Result<ExportPlan> {
        let at = if self.position > 0 { row_at(manager, self.position)? } else { None };
        let mut tail_drained = false;
        if at.is_none()
            && !self.tail.is_empty()
            && let Ok(line) = parse_export_line(&self.tail)
            && let Some(sha) = manager.drained_record_digest(&line.device, line.epoch, line.sequence)?
        {
            tail_drained = sha == spud_proto::digest::sha256_hex(&line.record).as_str();
        }
        Ok(ExportPlan { at, tail_drained, next: rows_after(manager, self.position, EXPORT_ROWS)? })
    }

    /// Append the planned rows: every line of the pass, then one sync, then one position
    /// write (before, each line was synced and the position rewritten for every record).
    /// Returns the devices whose lines were written and synced.
    pub(crate) fn apply(&mut self, plan: ExportPlan, ack: Option<&ConsumerAck>) -> Result<Vec<String>> {
        if self.file.is_none() {
            self.reopen()?;
        }
        self.reconcile_tail(&plan)?;
        let mut touched = Vec::new();
        let mut pending: Option<i64> = None;
        let mut pending_devices = Vec::new();
        for row in plan.next {
            if u64::try_from(row.rowid).is_ok_and(|r| r <= self.position) {
                continue;
            }
            let line = row.line()?;
            let len = u64::try_from(line.len().saturating_add(1)).map_err(|_| Error::new("export_line"))?;
            if len > self.max_bytes {
                self.flush(&mut pending, &mut pending_devices, &mut touched)?;
                return Err(Error::new("export_record_too_large"));
            }
            if self.bytes > 0 && self.bytes.saturating_add(len) > self.max_bytes {
                // Everything written goes to disk, and the position past it, before the file
                // is renamed: a rotated file holds only synced lines the position covers.
                self.flush(&mut pending, &mut pending_devices, &mut touched)?;
                self.rotate(ack)?;
            }
            if let Err(error) = self.write_line(&line) {
                let _ = self.flush(&mut pending, &mut pending_devices, &mut touched);
                return Err(error);
            }
            self.tail = line;
            pending = Some(row.rowid);
            pending_devices.push(row.device);
        }
        self.flush(&mut pending, &mut pending_devices, &mut touched)?;
        Ok(touched)
    }

    /// Sync what was written since the last sync, then save the position past it. A failed
    /// sync cuts the file back to the last synced line; the next pass writes those rows again.
    /// A failed position write keeps the synced lines; the next pass finds them in the file.
    fn flush(&mut self, pending: &mut Option<i64>, devices: &mut Vec<String>, touched: &mut Vec<String>) -> Result<()> {
        let Some(rowid) = pending.take() else { return Ok(()) };
        let synced = match self.file.as_ref() {
            Some(_) if self.faults.hit(FaultOp::Sync) => Err(Error::new("export_sync")),
            Some(file) => {
                spud_wire::meter::bump(spud_wire::meter::Meter::FileSyncs);
                file.sync_all().map_err(|_| Error::new("export_sync"))
            }
            None => Err(Error::new("export_open")),
        };
        if let Err(error) = synced {
            devices.clear();
            self.bytes = self.synced_bytes;
            self.tail = self.synced_tail.clone();
            self.repair();
            return Err(error);
        }
        self.synced_bytes = self.bytes;
        self.synced_tail = self.tail.clone();
        touched.append(devices);
        self.advance(rowid)
    }

    /// The last line in the file is the record at the position, a record that has left the
    /// store, or a record after the position whose line was written but whose position was
    /// not saved. In the last case every line from the one after the position up to it must be
    /// exactly the stored rows in order; after a restart those lines may never have been
    /// synced, so they are checked against the digests taken when the file was opened.
    fn reconcile_tail(&mut self, plan: &ExportPlan) -> Result<()> {
        // The digests stay until a pass has checked them successfully.
        let checked = self.check_tail(plan)?;
        self.recent = None;
        if let Some(rowid) = checked {
            self.advance(rowid)?;
        }
        Ok(())
    }

    /// `Some(rowid)` when the position must move up to lines already in the file.
    fn check_tail(&mut self, plan: &ExportPlan) -> Result<Option<i64>> {
        if self.tail.is_empty() {
            return Ok(None);
        }
        if let Some(row) = &plan.at
            && row.line()? == self.tail
        {
            return Ok(None);
        }
        // Only a record at or below the position can have left the store.
        if plan.tail_drained {
            return Ok(None);
        }
        let mut found = None;
        for (k, row) in plan.next.iter().enumerate() {
            if row.line()? == self.tail {
                found = Some(k);
                break;
            }
        }
        let Some(k) = found else { return Err(Error::new("export_conflict")) };
        if let Some(recent) = &self.recent {
            let ahead = plan.next.get(..=k).ok_or(Error::new("export_conflict"))?;
            let from = recent.len().checked_sub(ahead.len()).ok_or(Error::new("export_conflict"))?;
            for (seen, row) in recent.iter().skip(from).zip(ahead) {
                if *seen != spud_proto::digest::sha256_hex(&row.line()?).to_bytes() {
                    return Err(Error::new("export_conflict"));
                }
            }
            // They are the right lines; make sure they are on disk before the position says so.
            if self.faults.hit(FaultOp::Sync) {
                return Err(Error::new("export_sync"));
            }
            let file = self.file.as_ref().ok_or(Error::new("export_open"))?;
            spud_wire::meter::bump(spud_wire::meter::Meter::FileSyncs);
            file.sync_all().map_err(|_| Error::new("export_sync"))?;
        }
        Ok(Some(plan.next.get(k).ok_or(Error::new("export_conflict"))?.rowid))
    }

    fn advance(&mut self, rowid: i64) -> Result<()> {
        let rowid = u64::try_from(rowid).map_err(|_| Error::new("export_position"))?;
        if rowid < self.position {
            return Err(Error::new("export_position"));
        }
        self.faults.check(FaultOp::Position, "export_position")?;
        store_export_position(&self.dir, rowid)?;
        self.position = rowid;
        Ok(())
    }

    /// Append one line (not yet synced; see [`Exporter::flush`]).
    fn write_line(&mut self, line: &[u8]) -> Result<()> {
        let len = u64::try_from(line.len().saturating_add(1)).map_err(|_| Error::new("export_line"))?;
        let mut bytes = Vec::with_capacity(line.len().saturating_add(1));
        bytes.extend_from_slice(line);
        bytes.push(b'\n');
        let result = self.append(&bytes);
        if let Err(error) = result {
            self.repair();
            return Err(error);
        }
        self.bytes = self.bytes.saturating_add(len);
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> Result<()> {
        let fault = self.faults.take(FaultOp::Write);
        let file = self.file.as_mut().ok_or(Error::new("export_open"))?;
        if let Some(partial) = fault {
            let cut = partial.unwrap_or(0).min(bytes.len());
            let _ = file.write_all(bytes.get(..cut).unwrap_or(&[]));
            return Err(Error::new("export_write"));
        }
        file.write_all(bytes).map_err(|_| Error::new("export_write"))
    }

    /// After a failed append the file is cut back to its last complete line. If even that
    /// fails, the next pass reopens the file, which cuts it the same way.
    fn repair(&mut self) {
        let cut = match self.file.as_ref() {
            Some(file) if !self.faults.hit(FaultOp::Truncate) => {
                file.set_len(self.bytes).is_ok() && file.sync_all().is_ok()
            }
            _ => false,
        };
        if !cut {
            self.file = None;
        }
    }

    /// Shift `.1..` up into the first free slot, deleting the oldest file only when every
    /// slot is used and the consumer has acknowledged every line in it. Safe to repeat after
    /// a failure at any step: a missing live file means only the reopen is left to do, and
    /// a gap in the chain is filled before anything is deleted.
    fn rotate(&mut self, ack: Option<&ConsumerAck>) -> Result<()> {
        let dir = self.path.parent().ok_or(Error::new("export_rotate"))?.to_path_buf();
        if exists(&self.path)? {
            let mut free = None;
            for index in 1..=self.keep {
                if !exists(&rotated_path(&self.path, index)?)? {
                    free = Some(index);
                    break;
                }
            }
            let free = match free {
                Some(index) => index,
                None => {
                    let oldest = rotated_path(&self.path, self.keep)?;
                    self.require_released(&oldest, ack)?;
                    self.faults.check(FaultOp::Remove, "export_rotate")?;
                    std::fs::remove_file(&oldest).map_err(|_| Error::new("export_rotate"))?;
                    self.oldest = None;
                    self.keep
                }
            };
            let mut index = free;
            while index > 1 {
                let from = rotated_path(&self.path, index - 1)?;
                let to = rotated_path(&self.path, index)?;
                self.faults.check(FaultOp::Rename, "export_rotate")?;
                std::fs::rename(&from, &to).map_err(|_| Error::new("export_rotate"))?;
                index -= 1;
            }
            self.file = None;
            self.faults.check(FaultOp::Rename, "export_rotate")?;
            std::fs::rename(&self.path, rotated_path(&self.path, 1)?).map_err(|_| Error::new("export_rotate"))?;
            sync_dir(&dir).map_err(|_| Error::new("export_rotate"))?;
            spud_wire::meter::bump(spud_wire::meter::Meter::FileSyncs);
            self.oldest = None;
        }
        self.file = None;
        if self.faults.hit(FaultOp::Open) {
            return Err(Error::new("export_open"));
        }
        let file = self.open_append()?;
        sync_dir(&dir).map_err(|_| Error::new("export_rotate"))?;
        spud_wire::meter::bump(spud_wire::meter::Meter::FileSyncs);
        self.file = Some(file);
        self.bytes = 0;
        self.synced_bytes = 0;
        self.synced_tail = self.tail.clone();
        // The tail stays: it is the last line of `.1`, which a crash before the next line
        // would find there again.
        Ok(())
    }

    /// Every line of `path` must be acknowledged by the consumer.
    fn require_released(&mut self, path: &Path, ack: Option<&ConsumerAck>) -> Result<()> {
        let ack = ack.ok_or(Error::new("export_unacknowledged"))?;
        let meta = std::fs::symlink_metadata(path).map_err(|_| Error::new("export_rotate"))?;
        let key = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino(), meta.len())
        };
        let cached = self.oldest.as_ref().filter(|(k, _)| *k == key).map(|(_, highest)| highest.clone());
        let highest = match cached {
            Some(highest) => highest,
            None => {
                let raw = if self.shared {
                    crate::exchange::read_own_shared(path, MAX_EXPORT_BYTES)
                        .ok()
                        .flatten()
                        .ok_or(Error::new("export_rotate"))?
                } else {
                    read_private_file_bounded(path, MAX_EXPORT_BYTES, ModeRule::ExactlyOwnerRw)
                        .map_err(|_| Error::new("export_rotate"))?
                };
                let mut highest = Highest::new();
                for line in raw.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                    let parsed = parse_export_line(line)?;
                    let slot = highest.entry((parsed.device, parsed.epoch)).or_insert(parsed.sequence);
                    *slot = (*slot).max(parsed.sequence);
                }
                self.oldest = Some((key, highest.clone()));
                highest
            }
        };
        if highest.iter().all(|((device, epoch), seq)| ack.covers(device, *epoch, *seq)) {
            Ok(())
        } else {
            Err(Error::new("export_unacknowledged"))
        }
    }
}

fn exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::new("export_rotate")),
    }
}

fn read_or_empty(path: &Path, max: u64, shared: bool) -> Result<Vec<u8>> {
    if shared {
        return crate::exchange::read_own_shared(path, max)
            .map(Option::unwrap_or_default)
            .map_err(|_| Error::new("export_open"));
    }
    match read_private_file_bounded(path, max, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => Ok(bytes),
        Err(spud_store::StoreError::Missing) => Ok(Vec::new()),
        Err(_) => Err(Error::new("export_open")),
    }
}

pub(crate) fn rotated_path(path: &Path, index: usize) -> Result<PathBuf> {
    let name = path.file_name().and_then(|n| n.to_str()).ok_or(Error::new("export_rotate"))?;
    Ok(path.with_file_name(format!("{name}.{index}")))
}

/// Rows one pass exports (one sync, one position write). A busy site stores tens of records a
/// second and a pass runs every 0.5–2 s, so this must stay well above that.
pub(crate) const EXPORT_ROWS: u32 = 256;
/// Most complete lines one pass can have written past the saved position, and one more.
const RECENT_LINES: usize = EXPORT_ROWS as usize + 1;

/// Digests of the last [`RECENT_LINES`] complete lines of `complete` (which ends in a newline
/// or is empty), oldest first.
fn recent_lines(complete: &[u8]) -> Vec<[u8; 32]> {
    let body = complete.strip_suffix(b"\n").unwrap_or(complete);
    if body.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<[u8; 32]> =
        body.rsplit(|b| *b == b'\n').take(RECENT_LINES).map(|l| spud_proto::digest::sha256_hex(l).to_bytes()).collect();
    out.reverse();
    out
}

/// Length up to and including the last newline, and the last complete line.
fn complete_tail(raw: &[u8]) -> (u64, Vec<u8>) {
    if raw.is_empty() {
        return (0, Vec::new());
    }
    let end = raw.iter().rposition(|b| *b == b'\n').map(|i| i.saturating_add(1)).unwrap_or(0);
    let prefix = raw.get(..end).unwrap_or(&[]);
    let start = prefix.get(..end.saturating_sub(1)).unwrap_or(&[]).iter().rposition(|b| *b == b'\n');
    let start = start.map(|i| i.saturating_add(1)).unwrap_or(0);
    let tail = prefix.get(start..end.saturating_sub(1)).unwrap_or(&[]).to_vec();
    (u64::try_from(end).unwrap_or(0), tail)
}

fn rows_after(manager: &Manager, position: u64, limit: u32) -> Result<Vec<WireRow>> {
    let pos = i64::try_from(position).map_err(|_| Error::new("export_position"))?;
    let mut stmt = manager.queue.0.db().prepare(
        "SELECT rowid, device, epoch, seq, source, body FROM manager_wire_records WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
    )?;
    let mut rows = stmt.query(spud_store::rusqlite::params![pos, limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(read_row(row)?);
    }
    Ok(out)
}

fn row_at(manager: &Manager, position: u64) -> Result<Option<WireRow>> {
    let pos = i64::try_from(position).map_err(|_| Error::new("export_position"))?;
    let mut stmt = manager
        .queue
        .0
        .db()
        .prepare("SELECT rowid, device, epoch, seq, source, body FROM manager_wire_records WHERE rowid = ?1")?;
    let mut rows = stmt.query([pos])?;
    match rows.next()? {
        Some(row) => Ok(Some(read_row(row)?)),
        None => Ok(None),
    }
}

fn read_row(row: &spud_store::rusqlite::Row<'_>) -> Result<WireRow> {
    let body: Vec<u8> = row.get(5)?;
    if body.len() > 16_384 {
        return Err(Error::new("export_line"));
    }
    Ok(WireRow {
        rowid: row.get(0)?,
        device: row.get(1)?,
        epoch: row.get(2)?,
        sequence: row.get(3)?,
        source: row.get(4)?,
        body,
    })
}

/// Stored records after the export position.
pub(crate) fn rows_waiting_export(manager: &Manager, position: u64) -> Result<u64> {
    let pos = i64::try_from(position).map_err(|_| Error::new("export_position"))?;
    let n: i64 =
        manager.queue.0.db().query_row("SELECT count(*) FROM manager_wire_records WHERE rowid > ?1", [pos], |r| {
            r.get(0)
        })?;
    u64::try_from(n.max(0)).map_err(|_| Error::new("export_position"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Files made under a larger `export_max_bytes` are still read when it is lowered: the
    /// gateway starts on them, and rotates them away as the consumer acknowledges them.
    #[test]
    fn files_larger_than_a_lowered_limit_are_still_read() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join(EXPORT_NAME);
        let write = |path: &Path, bytes: &[u8]| {
            let mut file = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(path).unwrap();
            std::io::Write::write_all(&mut file, bytes).unwrap();
        };
        let open = || Exporter::open(dir.path(), None, 32_768, 2, std::sync::Arc::default());
        write(&path, &b"x\n".repeat(20_000));
        assert_eq!(open().unwrap().bytes, 40_000);
        let older = rotated_path(&path, 1).unwrap();
        write(&older, &b"\n".repeat(40_000));
        let ack = ConsumerAck { schema: CONSUMER_ACK_SCHEMA.into(), devices: Vec::new() };
        open().unwrap().require_released(&older, Some(&ack)).unwrap();
        // Right after a rotation the tail is in the rotated file.
        write(&path, b"");
        write(&older, &b"y\n".repeat(20_000));
        assert_eq!(open().unwrap().tail, b"y");
    }

    #[test]
    fn complete_tail_cuts_a_fragment_and_finds_the_last_line() {
        assert_eq!(complete_tail(b""), (0, Vec::new()));
        assert_eq!(complete_tail(b"a\nb\n"), (4, b"b".to_vec()));
        assert_eq!(complete_tail(b"a\nb\nfrag"), (4, b"b".to_vec()));
        assert_eq!(complete_tail(b"only\n"), (5, b"only".to_vec()));
        assert_eq!(complete_tail(b"frag"), (0, Vec::new()));
    }

    #[test]
    fn consumer_ack_parser_refuses_bad_shapes() {
        let id = "a".repeat(64);
        let ok = format!(
            r#"{{"schema":"{CONSUMER_ACK_SCHEMA}","devices":[{{"device":"{id}","epoch":1,"through":3}}]}}"#
        );
        let parsed = parse_consumer_ack(ok.as_bytes()).unwrap();
        assert!(parsed.covers(&id, 1, 3));
        assert!(!parsed.covers(&id, 1, 4));
        assert!(!parsed.covers(&id, 2, 1));
        assert_eq!(parse_consumer_ack(&consumer_ack_bytes(&parsed).unwrap()).unwrap(), parsed);
        for bad in [
            ok.replace("\"through\":3", "\"through\":-1"),
            ok.replace("\"epoch\":1", "\"epoch\":0"),
            ok.replace(CONSUMER_ACK_SCHEMA, "other"),
            ok.replace(&id, &"A".repeat(64)),
            ok.replace("\"through\":3", "\"through\":3,\"through\":4"),
            ok.replace("\"through\":3", "\"through\":3,\"extra\":1"),
            format!(
                r#"{{"schema":"{CONSUMER_ACK_SCHEMA}","devices":[{{"device":"{id}","epoch":1,"through":3}},{{"device":"{id}","epoch":1,"through":3}}]}}"#
            ),
        ] {
            assert!(parse_consumer_ack(bad.as_bytes()).is_err(), "{bad}");
        }
        let lower = ConsumerAck {
            schema: CONSUMER_ACK_SCHEMA.into(),
            devices: vec![ConsumerDevice { device: id.clone(), epoch: 1, through: 2 }],
        };
        assert!(lower.regressed_from(&parsed));
        assert!(!parsed.regressed_from(&lower));
    }
}
