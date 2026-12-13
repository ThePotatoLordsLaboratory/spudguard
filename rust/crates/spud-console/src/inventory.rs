//! Inventory display model: what the phone console may say about package and listener inventories.
//!
//! The console does not depend on `spud-wire` or `spud-agent`. [`reduce`] reads the JSON body of
//! each `spudguard.inventory.fragment.v1` event (the same shape `spud_wire::inventory::InventoryEvent`
//! serialises to) together with the time the manager saw it, and keeps only what a person needs:
//! which device and stream, whether a census or delta is finished, counts, cap failures, unknown
//! reasons and how old the last good baseline is. It does not re-validate package or listener rows
//! and it grants no authority. It never writes anything.
//!
//! Rules this module keeps:
//!
//! * `Unknown` is its own state. A census that ended unknown never replaces the last good baseline
//!   and never reads as "no changes" or "no packages".
//! * A number that was never reported is `None`, not `0`.
//! * Nothing here says live coverage is qualified. Every event is `injected_unqualified`.
//!
//! Synthetic fixtures exercise this code. They do not prove dpkg/RPM, `/proc` or socket-listing
//! behaviour on any real machine.

use std::collections::BTreeMap;

use serde_json::Value as Json;

use crate::sources::{Reading, Why};

/// Fragment schema string, as in `spud_wire::inventory::SCHEMA`.
pub const SCHEMA: &str = "spudguard.inventory.fragment.v1";
/// Streams kept (device x stream x ecosystem). More are counted, not shown.
pub const MAX_STREAMS: usize = 64;
/// Events read per [`reduce`] call. More are counted, not read.
pub const MAX_EVENTS: usize = 100_000;
/// Listener snapshots are due every five minutes (`spud_agent::inventory::LISTENER_INTERVAL_MS`).
pub const LISTENER_INTERVAL_SECONDS: f64 = 300.0;
/// A listener baseline older than three due intervals is shown as stale. Display default only.
pub const LISTENER_STALE_AFTER_SECONDS: f64 = 3.0 * LISTENER_INTERVAL_SECONDS;
/// A report older than this is history, not current state.
pub const STALE_REPORT_SECONDS: f64 = 300.0;

/// Whole census, or only the changes against the last good baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CensusKind {
    /// `Begin` carried no base digest.
    Full,
    /// `Begin` named a base digest: only changes are sent.
    Delta,
}

/// Why a census ended unknown. The first eight are the wire reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnknownReason {
    /// The ecosystem is not supported.
    Unsupported,
    /// The export is absent.
    Absent,
    /// Reading the export failed.
    SourceFailed,
    /// A row or line was malformed.
    Malformed,
    /// The input size cap was reached.
    InputCap,
    /// The row-count cap was reached.
    RowCap,
    /// A key repeated.
    Duplicate,
    /// The export ended without its final newline.
    Incomplete,
    /// Fragments arrived out of order or with a hole. Decided here, not on the wire.
    SequenceGap,
}

impl UnknownReason {
    fn from_wire(s: &str) -> Option<Self> {
        Some(match s {
            "unsupported" => Self::Unsupported,
            "absent" => Self::Absent,
            "source_failed" => Self::SourceFailed,
            "malformed" => Self::Malformed,
            "input_cap" => Self::InputCap,
            "row_cap" => Self::RowCap,
            "duplicate" => Self::Duplicate,
            "incomplete" => Self::Incomplete,
            _ => return None,
        })
    }

    /// Fixed code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Absent => "absent",
            Self::SourceFailed => "source_failed",
            Self::Malformed => "malformed",
            Self::InputCap => "input_cap",
            Self::RowCap => "row_cap",
            Self::Duplicate => "duplicate",
            Self::Incomplete => "incomplete",
            Self::SequenceGap => "sequence_gap",
        }
    }

    /// Plain words.
    pub const fn plain(self) -> &'static str {
        match self {
            Self::Unsupported => "This kind of inventory is not supported on that machine.",
            Self::Absent => "The export the sensor reads was not there.",
            Self::SourceFailed => "Reading the export failed.",
            Self::Malformed => "A line in the export was malformed, so the census was abandoned.",
            Self::InputCap => "The export was larger than the sensor will read.",
            Self::RowCap => "The export had more rows than the sensor will keep.",
            Self::Duplicate => "The export listed the same item twice.",
            Self::Incomplete => "The export ended mid-line, so it may be cut short.",
            Self::SequenceGap => "Fragments arrived out of order or with one missing, so this census cannot be trusted.",
        }
    }

    /// True for the two reasons that mean a size limit was hit.
    pub const fn is_cap(self) -> bool {
        matches!(self, Self::InputCap | Self::RowCap)
    }
}

/// Where one census stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamState {
    /// Begun, not finished. Nothing is applied until it completes.
    InProgress,
    /// Finished and digest-checked by the sender.
    Complete,
    /// Ended without a usable result. The last good baseline is kept.
    Unknown(UnknownReason),
}

/// One device x stream x ecosystem, as of its latest census. Text comes from the wire and is
/// untrusted; the page runs it through `safe_text`.
#[derive(Clone, Debug, PartialEq)]
pub struct StreamView {
    /// Authenticated device identity (hex digest).
    pub device: String,
    /// Boot or epoch label.
    pub boot: String,
    /// Stream label.
    pub stream: String,
    /// `deb`, `rpm`, `listeners` or `unknown`.
    pub ecosystem: String,
    /// Kernel namespace label, or `unknown`.
    pub namespace: String,
    /// OS release label.
    pub release: String,
    /// Architecture label.
    pub arch: String,
    /// Identifier of the latest census.
    pub census_id: String,
    /// Full or delta.
    pub kind: CensusKind,
    /// State of the latest census.
    pub state: StreamState,
    /// Packages or listeners sent as new or changed so far in the latest census.
    pub upserts: u64,
    /// Items sent as removed so far in the latest census.
    pub removes: u64,
    /// Rows in the whole inventory as the sender counted them. `None` until the census ends.
    pub rows: Option<u64>,
    /// Input bytes the sender read. `None` until the census ends.
    pub input_bytes: Option<u64>,
    /// Manager time of the last event of the latest census, Unix seconds.
    pub last_event_at: Option<f64>,
    /// Manager time the last good census completed, Unix seconds. Survives later unknown ones.
    pub baseline_at: Option<f64>,
    /// Rows in that last good census.
    pub baseline_rows: Option<u64>,
}

impl StreamView {
    /// The cap that ended the latest census, if one did.
    pub fn cap_failure(&self) -> Option<UnknownReason> {
        match self.state {
            StreamState::Unknown(r) if r.is_cap() => Some(r),
            _ => None,
        }
    }
}

/// How old the last good baseline is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum BaselineAge {
    /// No census has ever completed for this stream (or the clock is unusable).
    Missing,
    /// Age in seconds. `stale` is `None` when no staleness threshold is defined for the ecosystem.
    Known {
        /// Seconds since the baseline completed (may be negative on clock skew).
        seconds: f64,
        /// Past the display threshold, if there is one.
        stale: Option<bool>,
    },
}

/// Age of `s`'s last good baseline at manager time `now`.
pub fn baseline_age(s: &StreamView, now: f64) -> BaselineAge {
    let Some(at) = s.baseline_at.filter(|t| t.is_finite()) else { return BaselineAge::Missing };
    if !now.is_finite() {
        return BaselineAge::Missing;
    }
    let seconds = now - at;
    // Package baselines refresh when the package database changes, so a fixed limit would be a guess.
    let stale = (s.ecosystem == "listeners").then_some(seconds > LISTENER_STALE_AFTER_SECONDS);
    BaselineAge::Known { seconds, stale }
}

/// Every stream, plus honest counts of what could not be shown.
#[derive(Clone, Debug, PartialEq)]
pub struct InventoryReport {
    /// Manager clock when produced.
    pub generated_at: f64,
    /// Streams, ordered by device, stream, ecosystem (bounded by [`MAX_STREAMS`]).
    pub streams: Vec<StreamView>,
    /// Streams past the bound that were not kept.
    pub streams_dropped: u64,
    /// Events refused as malformed, out of context or out of order.
    pub rejected_events: u64,
    /// Events past [`MAX_EVENTS`] that were not read.
    pub events_unread: u64,
}

/// Source of inventory state.
pub trait InventorySource: Send + Sync {
    /// Current report at manager time `now`.
    fn inventory(&self, now: f64) -> Reading<InventoryReport>;
}

/// Nothing connected.
impl InventorySource for crate::sources::Unwired {
    fn inventory(&self, _: f64) -> Reading<InventoryReport> {
        Reading::not_wired()
    }
}

/// A replay or other backend that never records inventory.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoInventory;

impl InventorySource for NoInventory {
    fn inventory(&self, _: f64) -> Reading<InventoryReport> {
        Reading::Unavailable(Why::NotRecorded)
    }
}

// ------------------------------------------------------------------ reducer

enum Step {
    Begin { delta: bool },
    Upsert,
    Remove,
    Complete { rows: u64, input_bytes: u64 },
    Unknown { reason: UnknownReason, rows: u64, input_bytes: u64 },
}

struct Parsed<'a> {
    device: &'a str,
    boot: &'a str,
    stream: &'a str,
    ecosystem: &'a str,
    namespace: &'a str,
    release: &'a str,
    arch: &'a str,
    census_id: &'a str,
    sequence: u32,
    step: Step,
}

/// `[A-Za-z0-9][A-Za-z0-9._:+-]{0,max-1}`, as `spud_wire::ids::is_label`.
fn label(s: Option<&str>, max: usize) -> Option<&str> {
    let s = s?;
    let mut bytes = s.bytes();
    let first = bytes.next()?;
    (first.is_ascii_alphanumeric()
        && s.len() <= max
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'+' | b'-')))
    .then_some(s)
}

fn hex64(s: Option<&str>) -> Option<&str> {
    let s = s?;
    (s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(s)
}

fn parse(body: &Json) -> Option<Parsed<'_>> {
    let o = body.as_object()?;
    if o.get("schema")?.as_str()? != SCHEMA || o.get("source_kind")?.as_str()? != "injected_unqualified" {
        return None;
    }
    let c = o.get("context")?.as_object()?;
    let text = |k: &str| c.get(k).and_then(Json::as_str);
    let ecosystem = text("ecosystem").filter(|e| matches!(*e, "deb" | "rpm" | "listeners" | "unknown"))?;
    hex64(text("policy_digest"))?;
    hex64(text("build_digest"))?;
    let sequence = u32::try_from(o.get("sequence")?.as_u64()?).ok()?;
    let change = o.get("change")?.as_object()?;
    let num = |k: &str| change.get(k).and_then(Json::as_u64);
    let step = match change.get("kind")?.as_str()? {
        "begin" => {
            let delta = match change.get("base_digest")? {
                Json::Null => false,
                Json::String(d) => {
                    hex64(Some(d))?;
                    true
                }
                _ => return None,
            };
            Step::Begin { delta }
        }
        "upsert" => Step::Upsert,
        "remove" => Step::Remove,
        "complete" => {
            hex64(change.get("digest").and_then(Json::as_str))?;
            Step::Complete { rows: num("rows")?, input_bytes: num("input_bytes")? }
        }
        "unknown" => Step::Unknown {
            reason: UnknownReason::from_wire(change.get("reason")?.as_str()?)?,
            rows: num("rows")?,
            input_bytes: num("input_bytes")?,
        },
        _ => return None,
    };
    Some(Parsed {
        device: hex64(text("device_id"))?,
        boot: label(text("boot_id"), 64)?,
        stream: label(text("stream"), 64)?,
        ecosystem,
        namespace: label(text("namespace"), 64)?,
        release: label(text("release"), 64)?,
        arch: label(text("arch"), 64)?,
        census_id: label(text("census_id"), 64)?,
        sequence,
        step,
    })
}

struct Work {
    view: StreamView,
    next_sequence: u32,
    open: bool,
}

/// Reduce recorded events, oldest first, to a report at manager time `now`.
///
/// Each item is `(observed_ms, body)`: the time the manager saw the event and the event JSON.
/// A census starts at `Begin` (sequence 0) and must then arrive in contiguous sequence order. A
/// hole ends that census as [`UnknownReason::SequenceGap`]. An event for no open census, or with a
/// different census or boot, is counted in `rejected_events` and changes nothing.
pub fn reduce<'a>(events: impl IntoIterator<Item = (i64, &'a Json)>, now: f64) -> InventoryReport {
    let mut work: BTreeMap<(String, String, String), Work> = BTreeMap::new();
    let (mut rejected, mut unread, mut dropped) = (0u64, 0u64, 0u64);
    for (i, (observed_ms, body)) in events.into_iter().enumerate() {
        if i >= MAX_EVENTS {
            unread = unread.saturating_add(1);
            continue;
        }
        let Some(p) = parse(body) else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        let seen = Some(observed_ms as f64 / 1000.0).filter(|t| t.is_finite());
        let key = (p.device.to_owned(), p.stream.to_owned(), p.ecosystem.to_owned());
        if let Step::Begin { delta } = p.step {
            if p.sequence != 0 {
                rejected = rejected.saturating_add(1);
                continue;
            }
            if !work.contains_key(&key) && work.len() >= MAX_STREAMS {
                dropped = dropped.saturating_add(1);
                continue;
            }
            // A new census replaces the old one's counts but keeps the last good baseline.
            let (baseline_at, baseline_rows) =
                work.get(&key).map_or((None, None), |w| (w.view.baseline_at, w.view.baseline_rows));
            work.insert(
                key,
                Work {
                    view: StreamView {
                        device: p.device.to_owned(),
                        boot: p.boot.to_owned(),
                        stream: p.stream.to_owned(),
                        ecosystem: p.ecosystem.to_owned(),
                        namespace: p.namespace.to_owned(),
                        release: p.release.to_owned(),
                        arch: p.arch.to_owned(),
                        census_id: p.census_id.to_owned(),
                        kind: if delta { CensusKind::Delta } else { CensusKind::Full },
                        state: StreamState::InProgress,
                        upserts: 0,
                        removes: 0,
                        rows: None,
                        input_bytes: None,
                        last_event_at: seen,
                        baseline_at,
                        baseline_rows,
                    },
                    next_sequence: 1,
                    open: true,
                },
            );
            continue;
        }
        let Some(w) = work.get_mut(&key).filter(|w| w.open && w.view.census_id == p.census_id && w.view.boot == p.boot)
        else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        w.view.last_event_at = seen;
        if p.sequence != w.next_sequence {
            w.view.state = StreamState::Unknown(UnknownReason::SequenceGap);
            w.open = false;
            continue;
        }
        w.next_sequence = w.next_sequence.saturating_add(1);
        match p.step {
            Step::Begin { .. } => {}
            Step::Upsert => w.view.upserts = w.view.upserts.saturating_add(1),
            Step::Remove => w.view.removes = w.view.removes.saturating_add(1),
            Step::Complete { rows, input_bytes } => {
                w.view.state = StreamState::Complete;
                w.view.rows = Some(rows);
                w.view.input_bytes = Some(input_bytes);
                w.view.baseline_at = seen;
                w.view.baseline_rows = Some(rows);
                w.open = false;
            }
            Step::Unknown { reason, rows, input_bytes } => {
                w.view.state = StreamState::Unknown(reason);
                w.view.rows = Some(rows);
                w.view.input_bytes = Some(input_bytes);
                w.open = false;
            }
        }
    }
    InventoryReport {
        generated_at: now,
        streams: work.into_values().map(|w| w.view).collect(),
        streams_dropped: dropped,
        rejected_events: rejected,
        events_unread: unread,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const D: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const H: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn ev(eco: &str, census: &str, seq: u32, change: Json) -> Json {
        json!({
            "schema": SCHEMA, "source_kind": "injected_unqualified", "sequence": seq,
            "context": {
                "device_id": D, "boot_id": "boot-1", "stream": "main", "policy_digest": H, "build_digest": H,
                "census_id": census, "release": "example-1", "arch": "amd64", "ecosystem": eco, "namespace": "unknown"
            },
            "change": change
        })
    }
    fn begin(eco: &str, census: &str, base: Option<&str>) -> Json {
        ev(eco, census, 0, json!({"kind": "begin", "base_digest": base}))
    }
    fn up(eco: &str, census: &str, seq: u32) -> Json {
        ev(eco, census, seq, json!({"kind": "upsert", "row": {"kind": "package"}}))
    }
    fn done(eco: &str, census: &str, seq: u32, rows: u64) -> Json {
        ev(eco, census, seq, json!({"kind": "complete", "digest": H, "rows": rows, "input_bytes": 10}))
    }
    fn unknown(eco: &str, census: &str, seq: u32, reason: &str) -> Json {
        ev(eco, census, seq, json!({"kind": "unknown", "reason": reason, "rows": 7, "input_bytes": 9}))
    }
    fn run(events: &[(i64, Json)], now: f64) -> InventoryReport {
        reduce(events.iter().map(|(t, b)| (*t, b)), now)
    }

    #[test]
    fn full_census_counts_and_completes() {
        let r = run(
            &[
                (1_000, begin("deb", "c1", None)),
                (2_000, up("deb", "c1", 1)),
                (3_000, up("deb", "c1", 2)),
                (4_000, done("deb", "c1", 3, 2)),
            ],
            10.0,
        );
        let s = &r.streams[0];
        assert_eq!((s.kind, s.state, s.upserts, s.removes, s.rows), (CensusKind::Full, StreamState::Complete, 2, 0, Some(2)));
        assert_eq!((s.baseline_at, s.baseline_rows, s.device.as_str()), (Some(4.0), Some(2), D));
        assert_eq!(baseline_age(s, 10.0), BaselineAge::Known { seconds: 6.0, stale: None });
        assert_eq!((r.rejected_events, r.streams_dropped, r.events_unread), (0, 0, 0));
    }

    #[test]
    fn in_progress_has_no_totals_and_no_baseline_yet() {
        let r = run(&[(1_000, begin("listeners", "c1", None)), (2_000, up("listeners", "c1", 1))], 10.0);
        let s = &r.streams[0];
        assert_eq!((s.state, s.rows, s.input_bytes, s.baseline_at), (StreamState::InProgress, None, None, None));
        assert_eq!(baseline_age(s, 10.0), BaselineAge::Missing);
    }

    #[test]
    fn unknown_keeps_the_last_good_baseline_and_flags_caps() {
        let r = run(
            &[
                (1_000, begin("deb", "c1", None)),
                (2_000, done("deb", "c1", 1, 50)),
                (900_000, begin("deb", "c2", Some(H))),
                (901_000, unknown("deb", "c2", 1, "row_cap")),
            ],
            1_000.0,
        );
        let s = &r.streams[0];
        assert_eq!(s.kind, CensusKind::Delta);
        assert_eq!(s.state, StreamState::Unknown(UnknownReason::RowCap));
        assert_eq!(s.cap_failure(), Some(UnknownReason::RowCap));
        assert_eq!((s.baseline_at, s.baseline_rows), (Some(2.0), Some(50)), "unknown never clears the last census");
        assert_eq!((s.rows, s.upserts), (Some(7), 0));
        let other = run(&[(1, begin("deb", "c", None)), (2, unknown("deb", "c", 1, "absent"))], 3.0);
        assert_eq!(other.streams[0].cap_failure(), None);
        assert_eq!(other.streams[0].baseline_at, None);
    }

    #[test]
    fn a_hole_in_the_sequence_ends_the_census_unknown() {
        let r = run(&[(1_000, begin("deb", "c1", None)), (2_000, up("deb", "c1", 2)), (3_000, done("deb", "c1", 3, 1))], 4.0);
        let s = &r.streams[0];
        assert_eq!(s.state, StreamState::Unknown(UnknownReason::SequenceGap));
        assert_eq!(s.baseline_at, None, "a broken census is never a baseline");
        assert_eq!(r.rejected_events, 1, "the late Complete had no open census");
    }

    #[test]
    fn stray_malformed_and_foreign_events_are_counted_not_applied() {
        let mut bad_digest = begin("deb", "c1", None);
        bad_digest["context"]["policy_digest"] = json!("xyz");
        let mut extra_kind = up("deb", "c1", 1);
        extra_kind["change"]["kind"] = json!("explode");
        let mut wrong_source = begin("deb", "c1", None);
        wrong_source["source_kind"] = json!("native_qualified");
        let r = run(
            &[
                (1, up("deb", "c9", 1)), // no census yet
                (2, bad_digest),
                (3, extra_kind),
                (4, wrong_source),
                (5, json!([1, 2, 3])),
                (6, begin("deb", "c1", None)),
                (7, up("deb", "other-census", 1)),
                (8, ev("deb", "c1", 1, json!({"kind": "unknown", "reason": "made_up", "rows": 0, "input_bytes": 0}))),
            ],
            9.0,
        );
        assert_eq!(r.streams.len(), 1);
        assert_eq!((r.streams[0].state, r.streams[0].upserts), (StreamState::InProgress, 0));
        assert_eq!(r.rejected_events, 7);
    }

    #[test]
    fn a_new_census_keeps_the_baseline_and_resets_counts() {
        let r = run(
            &[
                (1_000, begin("listeners", "c1", None)),
                (2_000, up("listeners", "c1", 1)),
                (3_000, done("listeners", "c1", 2, 1)),
                (4_000, begin("listeners", "c2", Some(H))),
                (5_000, up("listeners", "c2", 1)),
                (6_000, ev("listeners", "c2", 2, json!({"kind": "remove", "key": "socket:tcp:1:public"}))),
            ],
            2_000.0,
        );
        let s = &r.streams[0];
        assert_eq!((s.census_id.as_str(), s.state, s.upserts, s.removes), ("c2", StreamState::InProgress, 1, 1));
        assert_eq!(s.baseline_at, Some(3.0));
        assert_eq!(baseline_age(s, 2_000.0), BaselineAge::Known { seconds: 1_997.0, stale: Some(true) });
        assert_eq!(baseline_age(s, 100.0), BaselineAge::Known { seconds: 97.0, stale: Some(false) });
        assert_eq!(baseline_age(s, f64::NAN), BaselineAge::Missing);
    }

    #[test]
    fn streams_and_events_are_bounded() {
        let many: Vec<(i64, Json)> = (0..=MAX_STREAMS)
            .map(|i| {
                let mut b = begin("deb", "c", None);
                b["context"]["device_id"] = json!(format!("{i:064x}"));
                (1, b)
            })
            .collect();
        let r = run(&many, 2.0);
        assert_eq!((r.streams.len(), r.streams_dropped), (MAX_STREAMS, 1));
        let flood = json!([1]);
        let r = reduce((0..MAX_EVENTS + 5).map(|_| (0i64, &flood)), 1.0);
        assert_eq!((r.rejected_events, r.events_unread), (MAX_EVENTS as u64, 5));
    }

    #[test]
    fn sources_report_unavailable_never_empty() {
        assert_eq!(crate::sources::Unwired.inventory(1.0), Reading::Unavailable(Why::NotWired));
        assert_eq!(NoInventory.inventory(1.0), Reading::Unavailable(Why::NotRecorded));
    }
}
