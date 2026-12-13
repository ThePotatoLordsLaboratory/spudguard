//! Opt-in proof metadata. The ring manifest stays readable by older sensors.
use super::*;
use crate::spool::{PROOF_RECORD_BYTES, ProofTransport};
use serde_json::json;

pub(super) const FILE: &str = "proof-v1.json";
pub(super) const CLOSE_FILE: &str = "proof-close-v1.json";
const CLOSE_MAX_BYTES: u64 = 255;
const LEGACY_RECEIPT: &str = "blackbox_proof_admitted";
const RECEIPT_PREFIX: &str = "blackbox_proof_receipt:";
const GAP_FLOOR: &str = "blackbox_proof_gap_floor";
const VERSION: u8 = 1;
const MAX_NOTES: usize = 64;
// A worst-case canonical wire record is 986 bytes with one link and
// grows by at most 434 bytes for each additional link.
// Leave room in the codec's hard frame limit even if export first tries
// encoding a full proof-only prefix before selecting a smaller batch.
pub(super) const MAX_LINKS: usize = 7;
const _: () = assert!(986 + (MAX_LINKS - 1) * 434 <= PROOF_RECORD_BYTES);
const SIDE_SPACE: u64 = 4 * 1024 * 1024;
const MAX_BYTES: usize = 1024 * 1024;
const CHECKPOINT_MS: i64 = 600_000;
const CLOCK_TOLERANCE_MS: i64 = 2_000;
const TRANSITION_MS: i64 = 60_000;
const ADMIT_PER_TURN: usize = 4;
const MAX_INT: u64 = i64::MAX as u64;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum LinkKind {
    Member,
    Seal,
    Clear,
    Overwrite,
    Loss,
    LocalClear,
}

impl LinkKind {
    fn parse(kind: &str) -> Option<Self> {
        Some(match kind {
            "member" => Self::Member,
            "seal" => Self::Seal,
            "clear" => Self::Clear,
            "overwrite" => Self::Overwrite,
            "loss" => Self::Loss,
            "local_clear" => Self::LocalClear,
            _ => return None,
        })
    }

    fn loss(self) -> bool {
        matches!(self, Self::Overwrite | Self::Loss | Self::LocalClear)
    }

    fn valid_payload(self, payload: &str) -> bool {
        match self {
            Self::Loss if payload.is_empty() => false,
            Self::Loss | Self::LocalClear => {
                payload.len() <= 128 && payload.bytes().all(|b| (b' '..=b'~').contains(&b))
            }
            _ => is_hex(payload, 64),
        }
    }
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn positive(n: u64) -> bool {
    (1..=MAX_INT).contains(&n)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Link {
    seq: u64,
    kind: LinkKind,
    segment: u64,
    #[serde(deserialize_with = "text128")]
    payload: String,
    #[serde(deserialize_with = "text64")]
    head: String,
    loss: bool,
}

impl Link {
    fn valid(&self) -> bool {
        positive(self.seq)
            && positive(self.segment)
            && is_hex(&self.head, 64)
            && self.kind.valid_payload(&self.payload)
            && self.loss == self.kind.loss()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Links {
    observed_ms: i64,
    #[serde(deserialize_with = "bounded_links")]
    links: Vec<Link>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    segment: u64,
    chain_seq: u64,
    #[serde(deserialize_with = "text64")]
    chain_head: String,
    oldest_ms: i64,
    newest_ms: i64,
    observed_ms: i64,
    bytes: u64,
    records: u64,
    #[serde(deserialize_with = "text64")]
    file_sha256: String,
    #[serde(default)]
    clock_valid: bool,
    #[serde(default)]
    collection_valid: bool,
}

impl Seal {
    fn valid(&self) -> bool {
        positive(self.segment)
            && positive(self.chain_seq)
            && is_hex(&self.chain_head, 64)
            && self.oldest_ms > 0
            && self.newest_ms >= self.oldest_ms
            && self.observed_ms > 0
            && positive(self.bytes)
            && positive(self.records)
            && is_hex(&self.file_sha256, 64)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Pressure {
    Recording,
    ClearWanted,
    Bytes,
    Segments,
    PausedFreeSpace,
    UnknownFull,
}

impl Pressure {
    fn labels(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::Recording => (STATE_RECORDING, None),
            Self::ClearWanted => (STATE_CLEAR_WANTED, None),
            Self::Bytes => (STATE_FULL_WAITING, Some("bytes")),
            Self::Segments => (STATE_FULL_WAITING, Some("segments")),
            Self::PausedFreeSpace => (STATE_PAUSED_FREE_SPACE, Some("free_space")),
            Self::UnknownFull => (STATE_FULL_WAITING, None),
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Loss {
    from_ms: Option<i64>,
    to_ms: Option<i64>,
}

impl Loss {
    const UNKNOWN: Self = Self { from_ms: None, to_ms: None };

    fn new(lo: i64, hi: i64) -> Self {
        if lo <= 0 || hi < lo {
            return Self::UNKNOWN;
        }
        Self { from_ms: Some(lo), to_ms: Some(hi) }
    }

    fn valid(self) -> bool {
        match (self.from_ms, self.to_ms) {
            (None, None) => true,
            (Some(lo), Some(hi)) => lo > 0 && hi >= lo,
            _ => false,
        }
    }

    fn covering(self, other: Self) -> Self {
        match (self.from_ms.zip(self.to_ms), other.from_ms.zip(other.to_ms)) {
            (Some((lo, hi)), Some((other_lo, other_hi))) => Self::new(lo.min(other_lo), hi.max(other_hi)),
            _ => Self::UNKNOWN,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    observed_ms: i64,
    seq: u64,
    #[serde(deserialize_with = "text64")]
    head: String,
    first_sealed: Option<u64>,
    last_sealed: Option<u64>,
    open: Option<u64>,
    sealed_count: usize,
    newest_ms: Option<i64>,
    enabled: bool,
    pull_active: bool,
    on_full: OnFull,
    pressure: Pressure,
    used_bytes: u64,
    cap_bytes: u64,
    report_percent: u8,
    rejected_member_bytes: Option<u64>,
    proof_gaps: u64,
    #[serde(default)]
    clock_valid: bool,
    #[serde(default)]
    scope_valid: bool,
    collection_loss: Option<Loss>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    custody: Option<Box<super::clear_v2::CheckpointWitness>>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Note {
    Links(Links),
    Seal(Seal),
    Checkpoint(Checkpoint),
}

impl Note {
    fn valid(&self) -> bool {
        match self {
            Self::Links(chunk) => {
                chunk.observed_ms > 0
                    && !chunk.links.is_empty()
                    && chunk.links.iter().all(Link::valid)
                    && chunk.links.iter().zip(chunk.links.iter().skip(1)).all(|(prev, next)| next.seq == prev.seq + 1)
            }
            Self::Seal(seal) => seal.valid(),
            Self::Checkpoint(c) => {
                c.observed_ms > 0
                    && c.seq <= MAX_INT
                    && is_hex(&c.head, if c.seq == 0 { 0 } else { 64 })
                    && [c.first_sealed, c.last_sealed, c.open].into_iter().flatten().all(positive)
                    && c.newest_ms.is_none_or(|time| time > 0)
                    && c.used_bytes <= MAX_INT
                    && (MIN_MAX_BYTES..=MAX_MAX_BYTES).contains(&c.cap_bytes)
                    && (MIN_REPORT_PERCENT..=MAX_REPORT_PERCENT).contains(&c.report_percent)
                    && c.sealed_count <= MAX_SEGMENTS
                    && c.rejected_member_bytes.is_none_or(positive)
                    && c.proof_gaps <= MAX_INT
                    && c.collection_loss.is_none_or(Loss::valid)
                    && c.custody.as_ref().is_none_or(|witness| witness.valid())
            }
        }
    }

    fn event(&self, epoch: &str, rseq: u64, now_ms: i64) -> Result<AgentEvent, AgentError> {
        let (kind, observed_ms, proof) = match self {
            Self::Links(c) => ("blackbox_proof_links", c.observed_ms, json!({ "version": VERSION, "links": c.links })),
            Self::Seal(s) => (
                SEAL_KIND,
                s.observed_ms,
                json!({
                    "version": VERSION, "observed_ms": s.observed_ms, "oldest_ms": s.oldest_ms,
                    "newest_ms": s.newest_ms, "bytes": s.bytes, "records": s.records, "file_sha256": s.file_sha256,
                    "clock_valid": s.clock_valid, "collection_valid": s.collection_valid,
                }),
            ),
            Self::Checkpoint(c) => {
                let (state, cause) = c.pressure.labels();
                let mut body = json!({
                    "version": VERSION, "observed_ms": c.observed_ms, "seq": c.seq, "head": c.head,
                    "first_sealed": c.first_sealed, "last_sealed": c.last_sealed, "open": c.open,
                    "sealed_count": c.sealed_count, "newest_ms": c.newest_ms,
                    "enabled": c.enabled, "pull_active": c.pull_active, "clock_valid": c.clock_valid, "scope_valid": c.scope_valid,
                    "on_full": c.on_full, "state": state, "cause": cause, "used_bytes": c.used_bytes,
                    "cap_bytes": c.cap_bytes, "report_percent": c.report_percent, "segment_limit": MAX_SEGMENTS,
                    "rejected_member_bytes": c.rejected_member_bytes, "proof_gaps": c.proof_gaps,
                    "collection_loss": c.collection_loss,
                });
                if let Some(witness) = &c.custody {
                    let fields = serde_json::to_value(witness).map_err(|_| reject("blackbox_proof_encode"))?;
                    let body = body.as_object_mut().ok_or_else(|| reject("blackbox_proof_encode"))?;
                    let serde_json::Value::Object(fields) = fields else {
                        return Err(reject("blackbox_proof_encode"));
                    };
                    body.insert("version".into(), json!(2));
                    body.extend(fields);
                }
                ("blackbox_proof_checkpoint", c.observed_ms, body)
            }
        };
        let mut data = Map::from([
            ("kind".into(), Value::from(kind)),
            ("report_seq".into(), uint(rseq)),
            ("box_epoch".into(), Value::from(epoch)),
            ("proof".into(), Value::try_from(proof).map_err(|_| reject("blackbox_proof_encode"))?),
        ]);
        if let Self::Seal(s) = self {
            data.extend([
                ("status".into(), Value::from("sealed")),
                ("reason".into(), Value::from("ok")),
                ("ticket_no".into(), uint(0)),
                ("request_id".into(), Value::from("")),
                ("removed_segments".into(), uint(0)),
                ("from_segment".into(), uint(s.segment)),
                ("through_segment".into(), uint(s.segment)),
                ("chain_seq".into(), uint(s.chain_seq)),
                ("chain_head".into(), Value::from(s.chain_head.as_str())),
                ("newest_ms".into(), int(s.newest_ms)),
            ]);
        }
        AgentEvent::build(Source::Blackbox, Route::RetainOnly, now_ms.max(observed_ms), data)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    observed_ms: i64,
    turn_ms: Option<i64>,
    pressure: Pressure,
    gaps: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    custody: Option<(i64, bool)>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RejectedMember {
    bytes: u64,
    cap_bytes: u64,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ClockReading {
    #[serde(with = "boot_id_text")]
    boot_id: uuid::Uuid,
    wall_ms: i64,
    boot_ms: i64,
}

impl ClockReading {
    fn valid(self) -> bool {
        !self.boot_id.is_nil() && self.wall_ms > 0 && self.boot_ms >= 0
    }

    fn continuous_with(self, previous: Self) -> bool {
        if self.boot_id != previous.boot_id {
            return self.wall_ms >= previous.wall_ms;
        }
        let offset = i128::from(self.wall_ms) - i128::from(self.boot_ms);
        let old_offset = i128::from(previous.wall_ms) - i128::from(previous.boot_ms);
        (offset - old_offset).abs() <= i128::from(CLOCK_TOLERANCE_MS)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SegmentEvidence {
    id: u64,
    bytes: u64,
    first_run: Option<u64>,
    collection_valid: bool,
    #[serde(deserialize_with = "text64")]
    digest: String,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    version: u8,
    #[serde(deserialize_with = "text16")]
    epoch: String,
    #[serde(deserialize_with = "text16")]
    generation: String,
    seq: u64,
    #[serde(deserialize_with = "text64")]
    head: String,
    gaps: u64,
    last_note: u64,
    #[serde(default)]
    compacted_receipt: u64,
    #[serde(default)]
    root_admitted: bool,
    #[serde(default)]
    clean_close: bool,
    #[serde(default)]
    proof_run: u64,
    clock: Option<ClockReading>,
    #[serde(default)]
    clock_run: u64,
    run_first_ms: Option<i64>,
    segment: Option<SegmentEvidence>,
    #[serde(deserialize_with = "bounded_notes")]
    pending: VecDeque<Note>,
    last_checkpoint: Option<Sample>,
    #[serde(default)]
    tentative_root: bool,
    periodic_due_ms: i64,
    transition_due_ms: i64,
    transition_pending: bool,
    rejected_member: Option<RejectedMember>,
    collection_loss: Option<Loss>,
    collector_gap_mark: u64,
    withdrawn_mark: u64,
    ring_loss_marks: [u64; 7],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CloseRecord {
    run: u64,
    supervisor_starts: u64,
    sha256: String,
}

impl CloseRecord {
    fn read(dir: &Path) -> Option<Self> {
        let bytes = read_private_file_bounded(&dir.join(CLOSE_FILE), CLOSE_MAX_BYTES, ModeRule::ExactlyOwnerRw).ok()?;
        let record: Self = serde_json::from_slice(&bytes).ok()?;
        (record.run != 0 && positive(record.supervisor_starts) && is_hex(&record.sha256, 64)).then_some(record)
    }
}

fn bounded_text<'de, D: serde::Deserializer<'de>, const N: usize>(d: D) -> Result<String, D::Error> {
    struct Text<const N: usize>;
    impl<const N: usize> serde::de::Visitor<'_> for Text<N> {
        type Value = String;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {N} bytes of text")
        }

        fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<String, E> {
            if s.len() > N {
                return Err(E::invalid_length(s.len(), &self));
            }
            Ok(s.to_owned())
        }
    }
    d.deserialize_str(Text::<N>)
}

fn text16<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    bounded_text::<_, 16>(d)
}

fn text64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    bounded_text::<_, 64>(d)
}

fn text128<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    bounded_text::<_, 128>(d)
}

mod boot_id_text {
    use super::*;
    pub(super) fn serialize<S: serde::Serializer>(id: &uuid::Uuid, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(id)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<uuid::Uuid, D::Error> {
        uuid::Uuid::parse_str(&bounded_text::<_, 36>(d)?).map_err(serde::de::Error::custom)
    }
}

fn read_side(path: &Path) -> Result<Vec<u8>, spud_store::StoreError> {
    use spud_store::{StoreError, fs::{inode_of, open_regular_reader}};
    let before = check_private_file(path, ModeRule::ExactlyOwnerRw)?;
    if before.len() > MAX_BYTES as u64 {
        return Err(StoreError::TooLarge);
    }
    // Keep the SQLite-excluding lease and recheck both identity and private metadata.
    let file = open_regular_reader(path)?;
    let opened = file.metadata()?;
    check_private_meta(&opened, ModeRule::ExactlyOwnerRw)?;
    if inode_of(&before) != inode_of(&opened) {
        return Err(StoreError::PathChanged);
    }
    if opened.len() > MAX_BYTES as u64 {
        return Err(StoreError::TooLarge);
    }
    let mut data = Vec::with_capacity(opened.len() as usize + 1);
    let mut reader = file.take((MAX_BYTES + 1) as u64);
    let mut block = [0; 8192];
    loop {
        let n = reader.read(&mut block)?;
        if n == 0 {
            return Ok(data);
        }
        if data.len() + n > MAX_BYTES {
            return Err(StoreError::TooLarge);
        }
        if data.len() + n > data.capacity() {
            // An in-place grow can jump to the cap once, without geometric growth.
            data.reserve_exact(MAX_BYTES + 1 - data.len());
        }
        data.extend_from_slice(block.get(..n).ok_or(StoreError::TooLarge)?);
    }
}

// Even a fully escaped 128-byte field needs at most six input bytes per
// decoded byte. Check tokens before serde builds scratch or error text for a
// hostile field name. The JSON decoder still validates syntax and the fields
// independently enforce their decoded limits.
// Saved -> pending -> note tag -> link chunk -> links -> link is the
// deepest legal path. Bound nesting even when serde skips malformed content.
fn bounded_side_tokens(bytes: &[u8]) -> bool {
    const MAX_DEPTH: usize = 6;
    let mut depth = 0usize;
    let mut start = None;
    let mut escaped = false;
    for (offset, byte) in bytes.iter().copied().enumerate() {
        if let Some(start_offset) = start {
            if !escaped && byte == b'"' {
                start = None;
            } else if offset - start_offset > 6 * 128 {
                return false;
            }
            escaped = !escaped && byte == b'\\';
        } else {
            match byte {
                b'"' => start = Some(offset),
                b'{' | b'[' => {
                    depth += 1;
                    if depth > MAX_DEPTH {
                        return false;
                    }
                }
                b'}' | b']' => {
                    let Some(parent) = depth.checked_sub(1) else { return false };
                    depth = parent;
                }
                _ => {}
            }
        }
    }
    true
}

fn bounded_vec<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>, const N: usize>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    struct Bounded<T, const N: usize>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> serde::de::Visitor<'de> for Bounded<T, N> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "a sequence of at most {N} elements")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut out = Vec::new();
            while out.len() < N {
                match seq.next_element()? {
                    Some(value) => out.push(value),
                    None => return Ok(out),
                }
            }
            if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::invalid_length(N + 1, &self));
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Bounded::<T, N>(std::marker::PhantomData))
}

fn bounded_links<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Link>, D::Error> {
    bounded_vec::<_, _, MAX_LINKS>(d)
}

fn bounded_notes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<VecDeque<Note>, D::Error> {
    bounded_vec::<_, _, MAX_NOTES>(d).map(VecDeque::from)
}

impl Saved {
    fn valid(&self) -> bool {
        self.version == VERSION
            && is_hex(&self.epoch, 16)
            && is_hex(&self.generation, 16)
            && (!self.tentative_root || (self.last_note == 1 && self.pending.len() == 1
                && matches!(self.pending.front(), Some(Note::Checkpoint(c)) if c.seq == 0)))
            && self.seq <= MAX_INT
            && is_hex(&self.head, if self.seq == 0 { 0 } else { 64 })
            && self.gaps <= MAX_INT
            && self.last_note <= MAX_INT
            && self.last_note >= self.pending.len() as u64
            && self.compacted_receipt < self.first_note()
            && (!self.root_admitted || self.compacted_receipt != 0)
            && self.clock.is_none_or(ClockReading::valid)
            && self.clock.is_some() == self.run_first_ms.is_some()
            && self.run_first_ms.is_none_or(|ms| ms > 0 && self.clock_run > 0)
            && self.segment.as_ref().is_none_or(|s| positive(s.id) && s.bytes <= MAX_INT
                && s.first_run.is_none_or(|run| positive(run) && run <= self.clock_run)
                && (s.digest.is_empty() || is_hex(&s.digest, 64)))
            && self.rejected_member.is_none_or(|r| positive(r.bytes) && positive(r.cap_bytes))
            && self.collection_loss.is_none_or(Loss::valid)
            && self.pending.iter().all(Note::valid)
    }

    fn first_note(&self) -> u64 {
        self.last_note - self.pending.len() as u64 + 1
    }

    fn has_slot(&self) -> bool {
        self.pending.len() < MAX_NOTES && self.last_note < MAX_INT
    }

    fn push(&mut self, note: Note) -> bool {
        if !self.has_slot() {
            return false;
        }
        self.last_note += 1;
        self.pending.push_back(note);
        true
    }

    fn admit(
        &mut self,
        spool: &SpoolSink<'_>,
        manifest: &mut Manifest,
        now_ms: i64,
        receipt: &str,
        limit: usize,
        custody: bool,
    ) -> Result<(), AgentError> {
        let first = manifest.next_report_seq.max(1);
        let events = self
            .pending
            .iter()
            .take(limit)
            .enumerate()
            .map(|(i, note)| {
                let seq = first.saturating_add(i as u64);
                if !positive(seq) {
                    return Err(reject("blackbox_report_seq"));
                }
                note.event(&manifest.epoch, seq, now_ms)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if events.is_empty() {
            return Ok(());
        }
        let last = self.first_note() + events.len() as u64 - 1;
        let next = first + events.len() as u64;
        // The receipt cursor is an ordinary sequences row, committed with the
        // spool and shared report mark. Pending assertions live only in the side file.
        spool.admit_proof(&events, |tx| {
            let admitted = crate::state::sequence(tx, receipt)?;
            if admitted != self.compacted_receipt {
                return Err(reject("blackbox_proof_receipt"));
            }
            tx.execute("DELETE FROM sequences WHERE name GLOB 'blackbox_proof_receipt:*' AND name<>?1", [receipt])?;
            crate::state::set_sequence(tx, receipt, last)?;
            crate::state::set_sequence(tx, GAP_FLOOR, self.gaps)?;
            if custody {
                clear_v2::record_admissions(tx, &manifest.clear_v2, self.pending.iter().take(events.len()))?;
            }
            set_report_mark(tx, next - 1)
        })?;
        manifest.next_report_seq = next;
        self.pending.drain(..events.len());
        self.compacted_receipt = last;
        Ok(())
    }
}

#[cfg(test)]
type FixtureClock = fn(i64) -> Option<(u128, i64, i64)>;

pub(super) struct Proof {
    saved: Saved,
    supervisor_start: Option<u64>,
    needs_root: bool,
    needs_baseline: bool,
    transport: ProofTransport,
    durable_seq: u64,
    durable_head: String,
    receipt: String,
    evidence_db: spud_store::Db,
    database_gap_floor: u64,
    run_started: bool,
    boot_id: Option<uuid::Uuid>,
    segment_hash: Option<Sha256>,
    #[cfg(test)]
    clock_fixture: Option<FixtureClock>,
    #[cfg(test)]
    fixture_clock_ms: i64,
    last_turn_ms: Option<i64>,
    dirty: bool,
    extend_tail: bool,
    bad_checkpoint_seq: Option<u64>,
    save_error: Option<Instant>,
    admission_error: Option<Instant>,
}

fn ring_loss_marks(stats: &BlackboxStats) -> [u64; 7] {
    [
        stats.dropped_full,
        stats.dropped_paused,
        stats.unflushed_lost,
        stats.lost_segments,
        stats.torn_tails,
        stats.overwritten_segments,
        stats.local_cleared_segments,
    ]
}

impl Proof {
    pub(super) fn open(
        bb: &Blackbox,
        db: &Connection,
        new_manifest: bool,
        unclean: bool,
        supervisor_start: Option<u64>,
    ) -> Result<Self, AgentError> {
        // The caller has already installed and synced the new open marker.
        // Consume the previous close record before any save for this run.
        // A saturated counter no longer moves, so it cannot show that no run lies between two starts.
        let supervisor_start = supervisor_start.filter(|&start| {
            positive(start) && start < MAX_INT
                && crate::state::counter(db, crate::state::SUPERVISOR_STARTS).ok() == Some(start)
        });
        let close = if unclean { None } else { CloseRecord::read(&bb.dir) };
        let close = close.filter(|record| {
            supervisor_start.and_then(|start| start.checked_sub(1)) == Some(record.supervisor_starts)
        });
        remove_file_if_present(&bb.dir.join(CLOSE_FILE))?;
        sync_dir(&bb.dir)?;
        let loaded = read_side(&bb.dir.join(FILE));
        let missing = matches!(loaded, Err(spud_store::StoreError::Missing));
        let mut bound = false;
        let mut old = loaded.ok().filter(|bytes| bounded_side_tokens(bytes))
            .and_then(|bytes| {
                let saved = serde_json::from_slice::<Saved>(&bytes).ok().filter(Saved::valid)?;
                bound = saved.clean_close && close.is_some_and(|record| {
                    record.run == saved.proof_run && record.sha256 == hex::encode(Sha256::digest(&bytes))
                });
                Some(saved)
            });
        let floor = crate::state::sequence(db, GAP_FLOOR)?;
        let retained: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sequences WHERE name=?1 OR name GLOB 'blackbox_proof_receipt:*')",
            [LEGACY_RECEIPT], |r| r.get(0),
        )?;
        let admitted = match &old {
            Some(s) => crate::state::sequence(db, &format!("{RECEIPT_PREFIX}{}", s.generation))?,
            None => 0,
        };
        let chain = &bb.manifest.chain;
        let agrees = old.as_ref().is_some_and(|s| {
            s.epoch == bb.manifest.epoch && s.seq == chain.seq && s.head == chain.head
                && (s.compacted_receipt..=s.last_note).contains(&admitted)
        });
        if !agrees && let Some(custody) = &bb.clear_v2_custody {
            // Reconciliation may have advanced the chain since custody checked
            // the side. A new generation would discard its pending links.
            custody.verify_complete_links(&bb.manifest, false)
                .map_err(|_| reject("blackbox_clear_proof_unverified"))?;
        }
        let finished = agrees && bound;
        let pristine = new_manifest && !unclean && chain.seq == 0
            && bb.manifest.next_segment_id == 1 && bb.manifest.segments.is_empty();
        let needs_root = supervisor_start.is_some() && pristine && missing && !retained && floor == 0;
        let run = old.as_ref().map_or(0, |s| s.proof_run).checked_add(1)
            .ok_or_else(|| reject("blackbox_proof_run_limit"))?;
        let mut saved = match old.take() {
            Some(saved) if agrees => saved,
            old => {
                Saved {
                    version: VERSION,
                    epoch: bb.manifest.epoch.clone(),
                    generation: new_epoch(),
                    seq: chain.seq,
                    head: chain.head.clone(),
                    gaps: old.as_ref().map_or(floor, |s| s.gaps.max(floor)),
                    collector_gap_mark: old.as_ref().map_or(0, |s| s.collector_gap_mark),
                    withdrawn_mark: old.as_ref().map_or(0, |s| s.withdrawn_mark),
                    ring_loss_marks: old.as_ref().map_or([0; 7], |s| s.ring_loss_marks),
                    collection_loss: (!needs_root).then_some(Loss::UNKNOWN),
                    ..Saved::default()
                }
            }
        };
        saved.proof_run = run;
        // Seals also run during flush and Drop, outside the spool's lifetime.
        let path = spud_store::DbPath::new(db.path().ok_or_else(|| reject("blackbox_proof_db"))?)?;
        let options = spud_store::OpenOptions {
            busy_timeout: Duration::ZERO,
            cache_size_kib: Some(crate::state::EVIDENCE_DB_CACHE_KIB),
            ..spud_store::OpenOptions::read_only()
        };
        let mut proof = Self {
            receipt: format!("{RECEIPT_PREFIX}{}", saved.generation),
            evidence_db: spud_store::open_ro(&path, &options)?,
            database_gap_floor: floor,
            run_started: false,
            saved,
            supervisor_start,
            needs_root,
            needs_baseline: !agrees && !needs_root,
            transport: ProofTransport::default(),
            durable_seq: chain.seq,
            durable_head: chain.head.clone(),
            boot_id: None,
            segment_hash: None,
            #[cfg(test)]
            clock_fixture: None,
            #[cfg(test)]
            fixture_clock_ms: 0,
            last_turn_ms: None,
            dirty: true,
            extend_tail: false,
            bad_checkpoint_seq: None,
            save_error: None,
            admission_error: None,
        };
        if proof.saved.gaps < floor {
            proof.invalidate_collection();
            proof.saved.gaps = floor;
            proof.dirty = true;
        }
        let abandoned = agrees && proof.saved.tentative_root && admitted == 0;
        if agrees {
            while !proof.saved.pending.is_empty() && proof.saved.first_note() <= admitted {
                proof.saved.pending.pop_front();
                proof.dirty = true;
            }
            if admitted != proof.saved.compacted_receipt {
                proof.saved.compacted_receipt = admitted;
                proof.dirty = true;
            }
            if proof.saved.tentative_root {
                if abandoned {
                    proof.abandon_root();
                } else {
                    proof.saved.tentative_root = false;
                    proof.saved.root_admitted = true;
                    proof.dirty = true;
                }
            }
            proof.last_turn_ms = proof.saved.last_checkpoint.as_ref().map(|s| s.turn_ms.unwrap_or(s.observed_ms));
        }
        if !finished && !needs_root {
            proof.saved.segment = None;
            // A refused root already counted the uncovered boundary.
            if !abandoned {
                proof.gap();
            }
        }
        proof.restore_segment(bb);
        if unclean {
            proof.loss(0, 0);
        }
        if proof.saved.ring_loss_marks[0] != bb.manifest.stats.dropped_full
            || bb.manifest.stats.full_cause.as_deref() != Some("bytes")
            || proof.saved.rejected_member.is_some_and(|r| r.cap_bytes != bb.max_bytes())
        {
            proof.clear_rejected();
        }
        proof.observe_ring(&bb.manifest.stats);
        proof.observe_database()?;
        Ok(proof)
    }

    pub(super) fn transport(&self) -> ProofTransport {
        self.transport.clone()
    }

    pub(super) fn manifest_saved(&mut self, chain: &ChainState) {
        self.durable_seq = chain.seq;
        self.durable_head.clone_from(&chain.head);
    }

    fn covers(&self, chain: &ChainState) -> bool {
        self.durable_seq == chain.seq && self.durable_head == chain.head
    }

    fn read_clock(&self, _turn_ms: i64) -> Option<ClockReading> {
        #[cfg(test)]
        if let Some(read) = self.clock_fixture {
            return read(_turn_ms).map(|(id, wall_ms, boot_ms)| ClockReading {
                boot_id: uuid::Uuid::from_u128(id), wall_ms, boot_ms,
            }).filter(|reading| reading.valid());
        }
        let boot_id = self.boot_id?;
        let wall_ms = i64::try_from(std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).ok()?.as_millis()).ok()?;
        let boot = nix::time::clock_gettime(nix::time::ClockId::CLOCK_BOOTTIME).ok()?;
        let boot_ms = boot.tv_sec().checked_mul(1_000)?.checked_add(boot.tv_nsec() / 1_000_000)?;
        let sample = ClockReading { boot_id, wall_ms, boot_ms };
        sample.valid().then_some(sample)
    }

    fn sample_clock(&mut self, turn_ms: i64) -> (i64, bool) {
        #[cfg(test)]
        {
            self.fixture_clock_ms = turn_ms;
        }
        let reading = self.read_clock(turn_ms);
        let continuous = reading.zip(self.saved.clock)
            .is_some_and(|(now, previous)| now.continuous_with(previous));
        if !continuous {
            // Persist a change to an open segment's coverage even on an idle turn.
            // Advancing a continuous sample alone never schedules a side save.
            if self.saved.segment.as_ref().is_some_and(|s| s.first_run == Some(self.saved.clock_run)) {
                self.dirty = true;
            }
            self.saved.clock_run = self.saved.clock_run.saturating_add(1).min(MAX_INT);
            self.saved.run_first_ms = reading.map(|sample| sample.wall_ms);
        }
        // Use the next already-needed side save to persist the clock boundary.
        self.saved.clock = reading;
        (reading.map_or(turn_ms, |sample| sample.wall_ms), continuous)
    }

    #[cfg(test)]
    pub(super) fn fixture_clock(&mut self, read: FixtureClock) {
        self.clock_fixture = Some(read);
    }

    pub(super) fn opened_segment(&mut self, id: u64) {
        self.saved.segment = Some(SegmentEvidence {
            id,
            bytes: 0,
            first_run: None,
            collection_valid: true,
            digest: String::new(),
        });
        self.segment_hash = Some(Sha256::new());
        self.dirty = true;
    }

    pub(super) fn committed_member(&mut self, seg: &SegmentMeta, seq: u64, member: &[u8], ordinary: bool) {
        let witnessed = self.link_queued(seq);
        if let Some(evidence) = &mut self.saved.segment
            && evidence.id == seg.id
        {
            if evidence.bytes == 0 {
                evidence.first_run = self.saved.clock.map(|_| self.saved.clock_run);
            }
            if evidence.bytes.checked_add(member.len() as u64) != Some(seg.bytes) || !ordinary || !witnessed {
                evidence.collection_valid = false;
            }
            evidence.bytes = seg.bytes;
            if let Some(hash) = &mut self.segment_hash {
                hash.update(member);
            }
            self.dirty = true;
        }
    }

    fn restore_segment(&mut self, bb: &Blackbox) {
        let Some(evidence) = self.saved.segment.as_ref() else { return };
        let Some(seg) = bb.manifest.segments.iter()
            .find(|seg| !seg.closed && seg.id == evidence.id && seg.bytes == evidence.bytes)
        else {
            self.saved.segment = None;
            self.dirty = true;
            return;
        };
        let hash = (|| -> Result<Sha256, AgentError> {
            let file = open_checked(&bb.dir.join(&seg.file), false)?;
            let mut hash = Sha256::new();
            let bytes = std::io::copy(&mut file.take(seg.bytes), &mut hash)?;
            if bytes != seg.bytes || hex::encode(hash.clone().finalize()) != evidence.digest {
                return Err(reject("blackbox_proof_segment_hash"));
            }
            Ok(hash)
        })();
        match hash {
            Ok(hash) => self.segment_hash = Some(hash),
            Err(_) => self.invalidate_collection(),
        }
    }

    pub(super) fn invalidate_collection(&mut self) {
        if let Some(segment) = &mut self.saved.segment
            && segment.bytes != 0 && segment.collection_valid
        {
            segment.collection_valid = false;
            self.dirty = true;
        }
    }

    fn sealed_validity(&mut self, seg: &SegmentMeta, observed_ms: i64) -> (bool, bool) {
        let Some(evidence) = self.saved.segment.take().filter(|e| e.id == seg.id) else {
            return (false, false);
        };
        let hash = self.segment_hash.take();
        self.dirty = true;
        let clock_valid = self.saved.clock.is_some()
            && self.saved.clock_run < MAX_INT
            && evidence.first_run == Some(self.saved.clock_run)
            && self.saved.run_first_ms.is_some_and(|first| seg.min_ms >= first.saturating_sub(CLOCK_TOLERANCE_MS))
            && seg.max_ms <= observed_ms.saturating_add(CLOCK_TOLERANCE_MS);
        let collection_valid = evidence.collection_valid && evidence.bytes == seg.bytes
            && hash.is_some_and(|hash| seg.sha256.as_ref().is_some_and(|digest| *digest == hex::encode(hash.finalize())));
        (clock_valid, collection_valid)
    }

    fn abandon_root(&mut self) {
        if let Some(Note::Checkpoint(root)) = self.saved.pending.pop_front()
            && let Some(loss) = root.collection_loss
        {
            self.saved.collection_loss = Some(loss);
        }
        self.saved.tentative_root = false;
        self.gap();
    }

    fn gap(&mut self) {
        self.invalidate_collection();
        self.saved.gaps = self.saved.gaps.saturating_add(1).min(MAX_INT);
        self.dirty = true;
    }

    pub(super) fn loss(&mut self, lo: i64, hi: i64) {
        self.invalidate_collection();
        let loss = Loss::new(lo, hi);
        self.saved.collection_loss = Some(self.saved.collection_loss.map_or(loss, |old| old.covering(loss)));
        self.dirty = true;
    }

    pub(super) fn rejected(&mut self, cause: &str, bytes: u64, cap_bytes: u64) {
        self.saved.rejected_member = (cause == "bytes").then_some(RejectedMember { bytes, cap_bytes });
        self.dirty = true;
    }

    pub(super) fn clear_rejected(&mut self) {
        self.dirty |= self.saved.rejected_member.take().is_some();
    }

    pub(super) fn known_loss(&mut self, mark: usize, value: u64, pending: &Pending) -> Result<(), AgentError> {
        let slot = self.saved.ring_loss_marks.get_mut(mark).ok_or_else(|| reject("blackbox_state"))?;
        *slot = value;
        self.loss(pending.min_ms, pending.max_ms);
        Ok(())
    }

    pub(super) fn observe_ring(&mut self, stats: &BlackboxStats) {
        let marks = ring_loss_marks(stats);
        if self.saved.ring_loss_marks != marks {
            self.loss(0, 0);
            self.saved.ring_loss_marks = marks;
        }
    }

    pub(super) fn link(&mut self, kind: &str, segment: u64, payload: &str, chain: &ChainState, now_ms: i64) {
        let (wall_ms, _) = self.sample_clock(now_ms);
        let Some(kind) = LinkKind::parse(kind) else { return self.gap() };
        if kind.loss() {
            self.loss(0, 0);
        }
        if matches!(kind, LinkKind::Clear | LinkKind::LocalClear | LinkKind::Overwrite) {
            self.clear_rejected();
        }
        if !positive(chain.seq) || !positive(segment) || !kind.valid_payload(payload) || now_ms <= 0 {
            return self.gap();
        }
        let can_push = self.saved.has_slot();
        let tail = match self.saved.pending.back_mut() {
            Some(Note::Links(chunk)) if self.extend_tail && chunk.links.len() < MAX_LINKS
                && chunk.links.last().is_some_and(|last| last.seq + 1 == chain.seq) => Some(chunk),
            _ if can_push => None,
            _ => return self.gap(),
        };
        let link = Link {
            seq: chain.seq,
            kind,
            segment,
            payload: payload.to_owned(),
            head: chain.head.clone(),
            loss: kind.loss(),
        };
        if let Some(chunk) = tail {
            chunk.links.push(link);
            chunk.observed_ms = chunk.observed_ms.max(wall_ms);
        } else {
            self.saved.push(Note::Links(Links { observed_ms: wall_ms, links: vec![link] }));
        }
        self.extend_tail = true;
        self.dirty = true;
    }

    fn link_queued(&self, seq: u64) -> bool {
        matches!(self.saved.pending.back(), Some(Note::Links(chunk))
            if chunk.links.last().is_some_and(|link| link.seq == seq))
    }

    pub(super) fn seal(&mut self, seg: &SegmentMeta, chain: &ChainState, stats: &BlackboxStats, now_ms: i64) {
        let (wall_ms, _) = self.sample_clock(now_ms);
        self.observe_ring(stats);
        // The ring has finished hashing. Compare a single DB snapshot with
        // the marks we held before capture, including the scoped receipt.
        let evidence_matches = self.observe_database().unwrap_or(false);
        let (clock_valid, collection_valid) = self.sealed_validity(seg, wall_ms);
        if !self.link_queued(chain.seq) {
            // The missing link already counted a gap. Facts cannot precede that link.
            return;
        }
        self.extend_tail = false;
        if !self.saved.has_slot() {
            return self.gap();
        }
        let seal = Seal {
            segment: seg.id,
            chain_seq: chain.seq,
            chain_head: chain.head.clone(),
            oldest_ms: seg.min_ms,
            newest_ms: seg.max_ms,
            observed_ms: wall_ms,
            clock_valid: self.run_started && clock_valid,
            collection_valid: self.run_started && evidence_matches && collection_valid,
            bytes: seg.bytes,
            records: seg.records,
            file_sha256: seg.sha256.clone().unwrap_or_default(),
        };
        if seal.valid() && self.saved.push(Note::Seal(seal)) {
            self.dirty = true;
        } else {
            self.gap();
        }
    }

    fn checkpoint(&mut self, sample: Checkpoint, periodic: bool, turn_ms: i64) {
        let seq = sample.seq;
        let last = Sample {
            observed_ms: sample.observed_ms,
            turn_ms: Some(turn_ms),
            pressure: sample.pressure,
            gaps: sample.proof_gaps,
            custody: sample.custody.as_ref().map(|witness| (witness.clear_accepted_no, witness.clear_held)),
        };
        let note = Note::Checkpoint(sample);
        if !note.valid() {
            if self.bad_checkpoint_seq != Some(seq) {
                self.gap();
                self.bad_checkpoint_seq = Some(seq);
            }
            return;
        }
        if self.saved.push(note) {
            self.extend_tail = false;
            self.bad_checkpoint_seq = None;
            if periodic {
                self.saved.periodic_due_ms = turn_ms.saturating_add(CHECKPOINT_MS);
            }
            self.saved.transition_due_ms = turn_ms.saturating_add(TRANSITION_MS);
            self.saved.transition_pending = false;
            self.saved.last_checkpoint = Some(last);
            // Transfer the loss to the queued note. Both the note and the ring
            // replay boundary are persisted together before any admission.
            self.saved.collection_loss = None;
            self.dirty = true;
        }
    }

    fn save(&mut self, bb: &Blackbox) -> bool {
        match self.try_save(bb) {
            Ok(saved) => saved,
            Err(e) => {
                log_error(&mut self.save_error, "save", &e);
                false
            }
        }
    }

    fn try_save(&mut self, bb: &Blackbox) -> Result<bool, AgentError> {
        self.observe_ring(&bb.manifest.stats);
        if self.run_started && !self.dirty {
            return Ok(true);
        }
        if self.save_error.is_some_and(|t| t.elapsed() < Duration::from_millis(MANIFEST_SAVE_MS as u64)) {
            return Ok(false);
        }
        if !Self::has_save_space(bb)? {
            return Ok(false);
        }
        self.write_side(bb, false)?;
        Ok(true)
    }

    fn has_save_space(bb: &Blackbox) -> Result<bool, AgentError> {
        let free = (bb.free_space)(&bb.dir)?;
        Ok(free.avail >= bb.floor(free.total).saturating_add(SIDE_SPACE))
    }

    fn write_side(&mut self, bb: &Blackbox, final_save: bool) -> Result<CappedBytes, AgentError> {
        self.saved.seq = bb.manifest.chain.seq;
        self.saved.head.clone_from(&bb.manifest.chain.head);
        if let Some(segment) = &mut self.saved.segment {
            segment.digest = self.segment_hash.as_ref().map_or_else(String::new, |hash| hex::encode(hash.clone().finalize()));
        }
        let mut bytes = CappedBytes(Vec::new());
        self.saved.clean_close = final_save;
        let encoded = serde_json::to_writer(&mut bytes, &self.saved);
        self.saved.clean_close = false;
        encoded.map_err(|_| reject("blackbox_proof_encode"))?;
        write_private_file_atomic(&bb.dir.join(FILE), &bytes.0)?;
        self.run_started = true;
        self.dirty = false;
        self.extend_tail = false;
        self.save_error = None;
        Ok(bytes)
    }

    fn database_marks(&self) -> spud_store::rusqlite::Result<(i64, i64, i64, i64)> {
        // One SELECT gives all four values from the same implicit SQLite read
        // transaction. The reader has no busy wait and captures never retry.
        self.evidence_db.prepare_cached(
            "SELECT coalesce((SELECT value FROM counters WHERE name='box_rows_withdrawn'),0),
                    coalesce((SELECT seq FROM sqlite_sequence WHERE name='gaps'),0),
                    coalesce((SELECT value FROM sequences WHERE name=?1),0),
                    coalesce((SELECT value FROM sequences WHERE name=?2),0)",
        ).and_then(|mut stmt| {
            stmt.query_row([&self.receipt, GAP_FLOOR], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?, row.get::<_, i64>(3)?))
            })
        })
    }

    fn observe_database(&mut self) -> Result<bool, AgentError> {
        let marks = self.database_marks();
        let (withdrawn, collector, receipt, floor) = match marks {
            Ok((withdrawn, collector, receipt, floor)) if withdrawn >= 0 && collector >= 0 && receipt >= 0 && floor >= 0 => {
                (withdrawn as u64, collector as u64, receipt as u64, floor as u64)
            }
            result => {
                self.invalidate_collection();
                result?;
                return Err(reject("blackbox_proof_db_marks"));
            }
        };
        let matches = withdrawn == self.saved.withdrawn_mark && collector == self.saved.collector_gap_mark
            && receipt == self.saved.compacted_receipt && floor == self.database_gap_floor;
        if withdrawn != self.saved.withdrawn_mark {
            // The shared counter cannot identify which withdrawn rows held proof.
            if self.saved.last_note > self.saved.pending.len() as u64 {
                self.gap();
            }
            self.saved.withdrawn_mark = withdrawn;
            self.dirty = true;
        }
        if collector != self.saved.collector_gap_mark {
            self.loss(0, 0);
            self.saved.collector_gap_mark = collector;
        }
        if receipt != self.saved.compacted_receipt || floor != self.database_gap_floor {
            self.invalidate_collection();
        }
        self.database_gap_floor = floor;
        if floor > self.saved.gaps {
            self.saved.gaps = floor;
            self.dirty = true;
        }
        Ok(matches)
    }

    fn due(&mut self, now_ms: i64, pressure: Pressure) -> (bool, bool) {
        if let Some(previous) = self.last_turn_ms && now_ms < previous {
            let delta = previous.saturating_sub(now_ms);
            self.saved.periodic_due_ms = self.saved.periodic_due_ms.saturating_sub(delta);
            self.saved.transition_due_ms = self.saved.transition_due_ms.saturating_sub(delta);
            self.saved.transition_pending = true;
            self.dirty = true;
        }
        self.last_turn_ms = Some(now_ms);
        if !self.saved.transition_pending && (self.saved.collection_loss.is_some()
            || self.saved.last_checkpoint.as_ref().is_some_and(|last| {
                last.pressure != pressure || last.gaps != self.saved.gaps
            }))
        {
            self.saved.transition_pending = true;
            self.dirty = true;
        }
        let periodic = now_ms >= self.saved.periodic_due_ms;
        let transition = self.saved.transition_pending && now_ms >= self.saved.transition_due_ms;
        (periodic, transition)
    }

    fn admit(
        &mut self,
        spool: &SpoolSink<'_>,
        manifest: &mut Manifest,
        now_ms: i64,
        custody: bool,
    ) -> Result<(), AgentError> {
        if self.saved.pending.is_empty() {
            return Ok(());
        }
        if custody && !manifest.unreported.is_empty() {
            return Err(reject("blackbox_clear_reports_pending"));
        }
        self.saved.admit(spool, manifest, now_ms, &self.receipt, ADMIT_PER_TURN, custody)?;
        self.database_gap_floor = self.saved.gaps;
        self.dirty = true;
        self.admission_error = None;
        Ok(())
    }
}

struct CappedBytes(Vec<u8>);

impl Write for CappedBytes {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_BYTES - self.0.len() {
            return Err(std::io::Error::other("blackbox_proof_size"));
        }
        let end = self.0.len() + bytes.len();
        if end > self.0.capacity() {
            let capacity = self.0.capacity().saturating_mul(2).max(end).min(MAX_BYTES);
            self.0.reserve_exact(capacity - self.0.len());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn log_error(last: &mut Option<Instant>, operation: &'static str, e: &AgentError) {
    if last.is_none_or(|t| t.elapsed() >= Duration::from_millis(MANIFEST_SAVE_MS as u64)) {
        tracing::warn!(operation, code = e.code(), "blackbox_proof_error");
        *last = Some(Instant::now());
    }
}

impl Blackbox {
    fn proof_pressure(&self) -> Pressure {
        self.proof_pressure_for(&self.manifest)
    }

    fn proof_pressure_for(&self, manifest: &Manifest) -> Pressure {
        match self.state_for(manifest) {
            STATE_RECORDING => Pressure::Recording,
            STATE_CLEAR_WANTED => Pressure::ClearWanted,
            STATE_PAUSED_FREE_SPACE => Pressure::PausedFreeSpace,
            _ => match manifest.stats.full_cause.as_deref() {
                Some("bytes") => Pressure::Bytes,
                Some("segments") => Pressure::Segments,
                _ => Pressure::UnknownFull,
            },
        }
    }

    fn proof_sample(&self, proof: &Proof, now_ms: i64, clock_continuous: bool, scope_valid: bool, pressure: Pressure) -> Checkpoint {
        let mut first_sealed = None;
        let mut last_sealed = None;
        let mut open = None;
        let mut sealed_count = 0;
        let mut newest_ms = None;
        let mut used_bytes = 0u64;
        for seg in &self.manifest.segments {
            if seg.closed {
                first_sealed.get_or_insert(seg.id);
                last_sealed = Some(seg.id);
                sealed_count += 1;
            } else if seg.bytes != 0 {
                open = Some(seg.id);
            }
            if seg.records != 0 {
                newest_ms = Some(newest_ms.map_or(seg.max_ms, |t: i64| t.max(seg.max_ms)));
            }
            used_bytes = used_bytes.saturating_add(seg.bytes);
        }
        Checkpoint {
            observed_ms: now_ms,
            seq: self.manifest.chain.seq,
            head: self.manifest.chain.head.clone(),
            first_sealed,
            last_sealed,
            open,
            sealed_count,
            newest_ms,
            enabled: self.config.enabled,
            pull_active: self.pull.active.is_some(),
            on_full: self.config.on_full,
            pressure,
            used_bytes,
            cap_bytes: self.max_bytes(),
            report_percent: self.config.report_percent,
            rejected_member_bytes: proof.saved.rejected_member
                .filter(|r| pressure == Pressure::Bytes && r.cap_bytes == self.max_bytes()
                    && r.bytes > r.cap_bytes.saturating_sub(used_bytes))
                .map(|r| r.bytes),
            clock_valid: clock_continuous
                && newest_ms.is_none_or(|ms| ms <= now_ms.saturating_add(CLOCK_TOLERANCE_MS)),
            scope_valid: scope_valid && proof.saved.gaps == 0,
            proof_gaps: proof.saved.gaps,
            collection_loss: proof.saved.collection_loss,
            custody: None,
        }
    }

    pub(crate) fn proof_transport(&self) -> Option<ProofTransport> {
        self.proof.as_ref().map(|proof| proof.transport())
    }

    pub(crate) fn start_proof<'a>(
        &mut self,
        spool: impl FnOnce() -> Result<SpoolSink<'a>, AgentError>,
        now_ms: i64,
    ) {
        if self.check_clear_v2_custody().is_err() {
            return;
        }
        let Some(mut proof) = self.proof.take() else { return };
        proof.boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()
            .and_then(|id| uuid::Uuid::parse_str(id.trim()).ok());
        proof.sample_clock(now_ms);
        let started = proof.save(self);
        if started && (proof.needs_root || proof.needs_baseline) {
            proof.last_turn_ms = Some(now_ms);
            let (observed_ms, continuous) = proof.sample_clock(now_ms);
            // A root candidate can assert scope only through the transaction that
            // stores its own receipt. A refused or interrupted root is never retried.
            let mut sample = self.proof_sample(&proof, observed_ms, continuous, proof.needs_root, self.proof_pressure());
            sample.scope_valid &= proof.observe_database().unwrap_or(false);
            sample.proof_gaps = proof.saved.gaps;
            sample.collection_loss = proof.saved.collection_loss;
            match self.custody_checkpoint_state().and_then(|state| self.custody_witness(state)) {
                Ok(witness) => {
                    sample.custody = witness;
                    proof.checkpoint(sample, true, now_ms);
                }
                Err(error) => {
                    proof.gap();
                    log_error(&mut proof.admission_error, "custody checkpoint", &error);
                }
            }
            if proof.needs_root {
                proof.saved.tentative_root = !proof.saved.pending.is_empty();
                let result = spool().and_then(|spool| {
                    if !proof.saved.tentative_root || !proof.save(self) {
                        return Err(reject("blackbox_proof_root"));
                    }
                    proof.admit(&spool, &mut self.manifest, observed_ms, self.clear_v2_custody.is_some())
                });
                if let Err(e) = result {
                    proof.abandon_root();
                    log_error(&mut proof.admission_error, "root", &e);
                } else {
                    proof.saved.tentative_root = false;
                    proof.saved.root_admitted = true;
                }
            }
            proof.needs_baseline = false;
        } else if proof.needs_root {
            proof.gap();
        }
        proof.needs_root = false;
        self.proof = Some(proof);
    }

    pub(crate) fn sample_proof_clock(&mut self, now_ms: i64) {
        if self.check_clear_v2_custody().is_err() {
            return;
        }
        if let Some(proof) = &mut self.proof {
            proof.sample_clock(now_ms);
        }
    }

    pub(crate) fn observe_proof_losses(&mut self) {
        if self.check_clear_v2_custody().is_err() {
            return;
        }
        if let Some(proof) = &mut self.proof {
            let _ = proof.observe_database();
        }
    }

    pub(super) fn finish_proof(&mut self) -> Result<(), &'static str> {
        let mut proof = self.proof.take().ok_or("side save failed")?;
        let supervisor_starts = proof.supervisor_start.ok_or("close record failed")?;
        // Drop can run after a long idle period. Save the last observation
        // even when no link or loss made the image dirty.
        #[cfg(test)]
        proof.sample_clock(proof.fixture_clock_ms);
        #[cfg(not(test))]
        proof.sample_clock(0);
        proof.observe_database().map_err(|_| "snapshot read failed")?;
        proof.observe_ring(&self.manifest.stats);
        let side = (|| {
            if !Proof::has_save_space(self)? {
                return Ok(None);
            }
            proof.write_side(self, true).map(Some)
        })().map_err(|e| {
            log_error(&mut proof.save_error, "save", &e);
            "side save failed"
        })?.ok_or("below the free-space floor")?;
        let record = CloseRecord {
            run: proof.saved.proof_run,
            supervisor_starts,
            sha256: hex::encode(Sha256::digest(&side.0)),
        };
        let bytes = serde_json::to_vec(&record).map_err(|_| "close record failed")?;
        write_private_file_atomic(&self.dir.join(CLOSE_FILE), &bytes).map_err(|_| "close record failed")
    }

    pub(crate) fn report_proof(&mut self, spool: &SpoolSink<'_>, now_ms: i64, can_admit: bool) {
        if self.check_clear_v2_custody().is_err() {
            return;
        }
        let Some(mut proof) = self.proof.take() else { return };
        let result = self.report_proof_inner(&mut proof, spool, now_ms, can_admit);
        if let Err(e) = result && !is_yield(&e) {
            log_error(&mut proof.admission_error, "report", &e);
        }
        self.proof = Some(proof);
    }

    fn report_proof_inner(
        &mut self,
        proof: &mut Proof,
        spool: &SpoolSink<'_>,
        now_ms: i64,
        can_admit: bool,
    ) -> Result<(), AgentError> {
        let (observed_ms, continuous) = proof.sample_clock(now_ms);
        proof.observe_ring(&self.manifest.stats);
        let covered = proof.covers(&self.manifest.chain);
        let observed = proof.observe_database();
        if !proof.run_started {
            // Persist the restart gap and the open-run mark before making the
            // first checkpoint. Defer capture to keep one save per turn.
            proof.save(self);
            return Ok(());
        }
        let pressure = self.proof_pressure();
        let (periodic, transition) = proof.due(now_ms, pressure);
        let custody = self.custody_checkpoint_state()?;
        let custody_changed = custody.is_some()
            && proof.saved.last_checkpoint.as_ref().and_then(|last| last.custody) != custody;
        if now_ms > 0 && (periodic || transition || custody_changed) && proof.saved.has_slot() && covered
            && (custody.is_none() || can_admit)
        {
            let scope_valid = proof.saved.root_admitted && observed.as_ref().is_ok_and(|matches| *matches);
            let mut sample = self.proof_sample(proof, observed_ms, continuous, scope_valid, pressure);
            sample.custody = self.custody_witness(custody)?;
            proof.checkpoint(sample, periodic, now_ms);
        }
        // At most one bounded (1 MiB) side image is saved in a report turn.
        if !proof.save(self) {
            return Ok(());
        }
        observed?;
        if can_admit && proof.transport.carries_proof() {
            proof.admit(spool, &mut self.manifest, observed_ms, self.clear_v2_custody.is_some())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_side_text_is_bounded_before_ownership() {
        let link = |payload: &str| format!(
            r#"{{"seq":1,"kind":"local_clear","segment":1,"payload":"{payload}","head":"{}","loss":true}}"#,
            "01".repeat(32),
        );
        let escaped = r"\u0022".repeat(128);
        let within = link(&escaped);
        assert!(bounded_side_tokens(within.as_bytes()));
        assert!(serde_json::from_str::<Link>(&within).unwrap().valid());
        // Short on disk, but longer than the payload's decoded field budget.
        assert!(serde_json::from_str::<Link>(&link(&"x".repeat(129))).is_err());
        // Refuse a huge unknown key before serde formats it as an error.
        let unknown = format!(r#"{{"{}":0}}"#, "x".repeat(800));
        assert!(!bounded_side_tokens(unknown.as_bytes()));
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join(FILE);
        let full = vec![b' '; MAX_BYTES];
        write_private_file_atomic(&path, &full).unwrap();
        assert_eq!(read_side(&path).unwrap(), full);
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"x").unwrap();
        assert!(matches!(read_side(&path), Err(spud_store::StoreError::TooLarge)));
    }

    #[test]
    fn proof_side_rejects_cap_sized_deep_malformed_input() {
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join(FILE);
        let mut file = br#"{"pending":["#.to_vec();
        for _ in 0..MAX_NOTES {
            file.extend_from_slice(br#"{"links":{"observed_ms":1,"links":[]}},"#);
        }
        file.resize(MAX_BYTES, b'[');
        write_private_file_atomic(&path, &file).unwrap();
        let read = read_side(&path).unwrap();
        assert_eq!(read.len(), MAX_BYTES);
        assert!(!bounded_side_tokens(&read));
    }
}

// The v2 transaction uses the proof image already committed at its pre-cut
// boundary. Staging a link uses the original acceptance time on every retry.
pub(super) mod clear_v2 {
    use super::*;
    use spud_wire::clear_v2::BlackboxClearResultV2;

    pub(in crate::blackbox) const MAX_IMAGE_BYTES: u64 = MAX_BYTES as u64;

    pub(in crate::blackbox) struct DatabaseMarks {
        withdrawn: u64,
        collector: u64,
        receipt: u64,
    }

    impl DatabaseMarks {
        fn from_saved(saved: &Saved) -> Self {
            Self {
                withdrawn: saved.withdrawn_mark,
                collector: saved.collector_gap_mark,
                receipt: saved.compacted_receipt,
            }
        }
    }

    pub(in crate::blackbox) struct Staged {
        // None means the image already has the exact link.
        pub bytes: Option<Vec<u8>>,
        pub marks: DatabaseMarks,
        pub link: LinkLocation,
    }

    #[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(in crate::blackbox) struct LinkLocation {
        #[serde(deserialize_with = "text16")]
        generation: String,
        note: u64,
    }

    impl LinkLocation {
        pub(in crate::blackbox) fn valid(&self) -> bool {
            is_hex(&self.generation, 16) && positive(self.note)
        }

        fn at_tail(saved: &Saved) -> Self {
            Self { generation: saved.generation.clone(), note: saved.last_note }
        }
    }

    impl Proof {
        pub(in crate::blackbox) fn clear_v2_started(&self) -> bool {
            self.supervisor_start.is_some() && self.run_started
        }

        pub(in crate::blackbox) fn clear_v2_has_gap(&self) -> bool {
            self.saved.gaps != 0
        }

        pub(in crate::blackbox) fn clear_v2_ready(
            &self,
            bb: &Blackbox,
            raw: &[u8],
        ) -> Result<bool, AgentError> {
            let ring_ready = self.covers(&bb.manifest.chain)
                && self.saved.seq == bb.manifest.chain.seq
                && self.saved.head == bb.manifest.chain.head
                && self.saved.root_admitted
                && self.saved.has_slot()
                && ring_loss_marks(&bb.manifest.stats) == self.saved.ring_loss_marks
                && parse_image(raw).is_ok_and(|saved| {
                    saved.epoch == bb.manifest.epoch
                        && saved.seq == self.saved.seq
                        && saved.head == self.saved.head
                        && saved.root_admitted
                        && saved.gaps == 0
                        && saved.has_slot()
                        && saved.last_note == self.saved.last_note
                        && saved.generation == self.saved.generation
                });
            if !ring_ready {
                return Ok(false);
            }
            self.clear_v2_database_matches(DatabaseMarks::from_saved(&self.saved))
        }

        pub(in crate::blackbox) fn clear_v2_receipt_cursor(&self) -> u64 {
            self.saved.compacted_receipt
        }

        pub(in crate::blackbox) fn clear_v2_database_matches(&self, staged: DatabaseMarks) -> Result<bool, AgentError> {
            let (withdrawn, collector, receipt, floor) = self.database_marks()?;
            Ok(u64::try_from(withdrawn).ok() == Some(staged.withdrawn)
                && u64::try_from(collector).ok() == Some(staged.collector)
                && u64::try_from(receipt).ok() == Some(staged.receipt)
                && u64::try_from(floor).ok() == Some(self.database_gap_floor))
        }

        pub(in crate::blackbox) fn clear_v2_time(&self, turn_ms: i64) -> Option<i64> {
            let reading = self.read_clock(turn_ms)?;
            let previous = self.saved.clock?;
            (reading.boot_id == previous.boot_id
                && reading.wall_ms >= previous.wall_ms
                && reading.boot_ms >= previous.boot_ms
                && reading.continuous_with(previous))
            .then_some(reading.wall_ms)
        }

        pub(in crate::blackbox) fn clear_v2_link(
            &mut self,
            cut: &BlackboxClearResultV2,
            chain: &ChainState,
        ) {
            if self.saved.seq == chain.seq && self.saved.head == chain.head {
                return;
            }
            if append(&mut self.saved, cut) {
                self.manifest_saved(chain);
                self.extend_tail = false;
                self.dirty = true;
            } else {
                self.gap();
            }
        }
    }

    impl Blackbox {
        pub(in crate::blackbox) fn clear_v2_pressure(
            &self,
        ) -> (&'static str, Option<&'static str>, bool) {
            self.clear_v2_pressure_for(&self.manifest)
        }

        pub(in crate::blackbox) fn clear_v2_pressure_for(
            &self,
            manifest: &Manifest,
        ) -> (&'static str, Option<&'static str>, bool) {
            let pressure = self.proof_pressure_for(manifest);
            let (state, cause) = pressure.labels();
            (
                state,
                cause,
                matches!(
                    pressure,
                    Pressure::ClearWanted | Pressure::Bytes | Pressure::Segments
                ),
            )
        }
    }

    /// Prepare the full next proof image in memory before any unlink. An
    /// already-published image is accepted only if its tail is the exact link.
    pub(in crate::blackbox) fn prepare(
        raw: &[u8],
        cut: &BlackboxClearResultV2,
        compacted_receipt: Option<u64>,
    ) -> Result<Staged, AgentError> {
        let mut saved = parse_image(raw)?;
        if let Some(cursor) = compacted_receipt {
            // Ordinary proof admission can advance the DB receipt after its
            // last side save. Stage the image at the currently observed cursor.
            if !(saved.compacted_receipt..=saved.last_note).contains(&cursor) {
                return Err(reject("blackbox_clear_proof_cursor"));
            }
            while !saved.pending.is_empty() && saved.first_note() <= cursor {
                saved.pending.pop_front();
            }
            saved.compacted_receipt = cursor;
        }
        let marks = DatabaseMarks::from_saved(&saved);
        if saved.epoch != cut.box_epoch {
            return Err(reject("blackbox_clear_proof_image"));
        }
        if let Some(note) = note(cut)
            && saved.seq == cut.post_seq.unwrap_or_default() as u64
            && cut.post_head.as_ref() == Some(&saved.head)
            && let Some(Note::Links(tail)) = saved.pending.back()
            && same_cut_note(tail, &note)
        {
            return Ok(Staged { bytes: None, marks, link: LinkLocation::at_tail(&saved) });
        }
        if !append(&mut saved, cut) {
            return Err(reject("blackbox_clear_proof_image"));
        }
        let mut bytes = CappedBytes(Vec::new());
        serde_json::to_writer(&mut bytes, &saved)
            .map_err(|_| reject("blackbox_clear_proof_image"))?;
        Ok(Staged { bytes: Some(bytes.0), marks, link: LinkLocation::at_tail(&saved) })
    }

    fn admission_table_exists(db: &Connection) -> Result<bool, AgentError> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='blackbox_clear_admission')",
            [],
            |row| row.get(0),
        )?)
    }

    fn link_digest(note: &Links) -> Result<String, AgentError> {
        let bytes = spud_proto::canonical::to_vec_serialize(note).map_err(|_| reject("blackbox_proof_encode"))?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    pub(super) fn record_admissions<'a>(
        tx: &Connection,
        journal: &super::super::clear_v2::Journal,
        batch: impl Iterator<Item = &'a Note>,
    ) -> Result<(), AgentError> {
        for entry in batch {
            let Note::Links(actual) = entry else { continue };
            let Some((cut, _)) = journal.complete_links().find(|(cut, _)| {
                actual.links.iter().any(|link| matches!(link.kind, LinkKind::Clear) && cut.ticket_digest == link.payload)
            }) else {
                continue;
            };
            if !note(cut).is_some_and(|expected| same_cut_note(actual, &expected)) {
                return Err(reject("blackbox_clear_proof_unverified"));
            }
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS blackbox_clear_admission (
                    intent_digest TEXT PRIMARY KEY,
                    box_epoch TEXT NOT NULL,
                    ticket_no INTEGER NOT NULL,
                    link_digest TEXT NOT NULL
                ) WITHOUT ROWID",
            )?;
            tx.execute(
                "INSERT INTO blackbox_clear_admission(intent_digest,box_epoch,ticket_no,link_digest)
                 VALUES(?1,?2,?3,?4)",
                (&cut.ticket_digest, &cut.box_epoch, cut.ticket_no, link_digest(actual)?),
            )?;
        }
        Ok(())
    }

    pub(in crate::blackbox) fn prune_admissions(
        db: &Connection,
        epoch: &str,
        journal: &super::super::clear_v2::Journal,
    ) -> Result<(), AgentError> {
        if admission_table_exists(db)? {
            let keys = serde_json::to_string(&journal.retained_keys().collect::<Vec<_>>())
                .map_err(|_| reject("blackbox_clear_admission_keys"))?;
            db.execute(
                "DELETE FROM blackbox_clear_admission
                 WHERE box_epoch<>?1 OR intent_digest NOT IN (SELECT value FROM json_each(?2))",
                (epoch, keys),
            )?;
        }
        Ok(())
    }

    pub(in crate::blackbox) struct PendingAdmission {
        side: Saved,
        last: u64,
        gap_floor: u64,
    }

    impl PendingAdmission {
        pub(in crate::blackbox) fn admit(
            mut self,
            spool: &SpoolSink<'_>,
            manifest: &mut Manifest,
        ) -> Result<(), AgentError> {
            let receipt = format!("{RECEIPT_PREFIX}{}", self.side.generation);
            self.side.gaps = self.side.gaps.max(self.gap_floor);
            while self.side.compacted_receipt < self.last {
                let remaining = (self.last - self.side.compacted_receipt) as usize;
                // Use the observation times in the surviving notes. A
                // restart supplies no new proof observations for this batch.
                self.side.admit(spool, manifest, 0, &receipt, remaining.min(ADMIT_PER_TURN), true)?;
            }
            Ok(())
        }
    }

    pub(in crate::blackbox) fn verify_complete_links<'a>(
        raw: Option<&[u8]>,
        db_path: Option<&spud_store::DbPath>,
        epoch: &str,
        chain: &ChainState,
        cuts: impl Iterator<Item = (&'a BlackboxClearResultV2, Option<&'a LinkLocation>)>,
    ) -> Result<Option<PendingAdmission>, AgentError> {
        let unverified = || reject("blackbox_clear_proof_unverified");
        let options = spud_store::OpenOptions {
            busy_timeout: Duration::ZERO,
            cache_size_kib: Some(64),
            ..spud_store::OpenOptions::read_only()
        };
        let db = spud_store::open_ro(db_path.ok_or_else(unverified)?, &options)?;
        let tx = db.unchecked_transaction()?;
        let has_admissions = admission_table_exists(&tx)?;
        // The cursor selects the still-pending portion of a matching side
        // image. It cannot establish admission of any particular clear.
        let side = match raw.and_then(|bytes| parse_image(bytes).ok()) {
            Some(mut side) if side.epoch == epoch && side.seq == chain.seq && side.head == chain.head => {
                let cursor = crate::state::sequence(&tx, &format!("{RECEIPT_PREFIX}{}", side.generation))?;
                if (side.compacted_receipt..=side.last_note).contains(&cursor) {
                    while !side.pending.is_empty() && side.first_note() <= cursor {
                        side.pending.pop_front();
                    }
                    side.compacted_receipt = cursor;
                    Some(side)
                } else {
                    None
                }
            }
            _ => None,
        };
        let mut last = 0;
        for (cut, location) in cuts {
            if cut.box_epoch != epoch || location.is_some_and(|location| !location.valid()) {
                return Err(unverified());
            }
            let expected = note(cut).ok_or_else(unverified)?;
            if has_admissions {
                let admitted: Option<String> = tx.query_row(
                    "SELECT link_digest FROM blackbox_clear_admission WHERE intent_digest=?1 AND box_epoch=?2",
                    (&cut.ticket_digest, epoch),
                    |row| row.get(0),
                ).optional()?;
                if let Some(admitted) = admitted && admitted == link_digest(&expected)? {
                    continue;
                }
            }
            let side = side.as_ref().ok_or_else(unverified)?;
            let position = side.pending.iter().enumerate().find_map(|(index, entry)| {
                let position = side.first_note() + index as u64;
                (location.is_none_or(|location| location.generation == side.generation && location.note == position)
                    && matches!(entry, Note::Links(actual) if same_cut_note(actual, &expected))).then_some(position)
            }).ok_or_else(unverified)?;
            last = last.max(position);
        }
        if last == 0 {
            return Ok(None);
        }
        let side = side.ok_or_else(unverified)?;
        let gap_floor = crate::state::sequence(&tx, GAP_FLOOR)?;
        Ok(Some(PendingAdmission { side, last, gap_floor }))
    }

    fn same_cut_note(actual: &Links, expected: &Links) -> bool {
        matches!((actual.links.as_slice(), expected.links.as_slice()), ([a], [b])
            if actual.observed_ms == expected.observed_ms && matches!(a.kind, LinkKind::Clear)
                && a.seq == b.seq && a.segment == b.segment && a.payload == b.payload
                && a.head == b.head && a.loss == b.loss)
    }

    fn parse_image(raw: &[u8]) -> Result<Saved, AgentError> {
        if !bounded_side_tokens(raw) {
            return Err(reject("blackbox_clear_proof_image"));
        }
        serde_json::from_slice::<Saved>(raw)
            .ok()
            .filter(Saved::valid)
            .ok_or_else(|| reject("blackbox_clear_proof_image"))
    }

    fn append(saved: &mut Saved, cut: &BlackboxClearResultV2) -> bool {
        if saved.epoch != cut.box_epoch
            || Some(saved.seq as i64) != cut.pre_seq
            || Some(&saved.head) != cut.pre_head.as_ref()
            || !saved.root_admitted
            || saved.gaps != 0
        {
            return false;
        }
        let Some(note) = note(cut) else { return false };
        if !saved.push(Note::Links(note)) {
            return false;
        }
        saved.seq = cut.post_seq.unwrap_or_default() as u64;
        saved.head = cut.post_head.clone().unwrap_or_default();
        saved.clean_close = false;
        saved.rejected_member = None;
        true
    }

    fn note(cut: &BlackboxClearResultV2) -> Option<Links> {
        let link = Link {
            seq: u64::try_from(cut.post_seq?).ok()?,
            kind: LinkKind::Clear,
            segment: u64::try_from(cut.segment).ok()?,
            payload: cut.ticket_digest.clone(),
            head: cut.post_head.clone()?,
            loss: false,
        };
        Some(Links {
            observed_ms: cut.accepted_ms?,
            links: vec![link],
        })
    }
}
