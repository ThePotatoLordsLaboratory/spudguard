//! Event-time evaluation with a bounded reorder window per asset and stream (program plan:
//! "event time with a bounded reorder window, registered as an intentional change").
//!
//! [`RuleEngine::with_event_time`] builds an engine whose counting clauses (frequency,
//! group frequency, if-matched, first-seen, rule-wide cooldowns) run on each event's own
//! time instead of the manager's processing clock. [`RuleEngine::evaluate`] is refused on
//! such an engine and keeps its exact compatibility behaviour on every other engine.
//!
//! **Streams.** A machine's sources do not share one clock: a journal reader that resumes
//! after a restart delivers minutes-old lines in order while health records carry "now".
//! [`RuleEngine::submit_in`] therefore takes the stream the event came from
//! ([`EventStream`]: journal, audit, fim, tail, other), which the caller takes from the
//! authenticated envelope, never from the record's text. Ordering and lateness are judged
//! per (asset, stream). [`RuleEngine::submit`] names no stream: its events go to one
//! unnamed stream of their asset, and an engine used only through it behaves exactly as
//! before streams existed (one clock per asset). Each asset has at most
//! [`STREAMS_PER_ASSET`] stream clocks (the unnamed one and the five named ones).
//!
//! **How it works.** `submit` and `submit_in` take an event, the caller's token for it (for
//! example the stored record id), its event time and the manager's processing time. Each
//! stream of an asset has its own clock: `newest`, the newest event time admitted for it,
//! and `released`, the newest event time already evaluated for it. An event is held in a
//! small buffer and evaluated ("released") in event-time order within its stream, ties in
//! arrival order, once it is the oldest held event of its stream and one of these is true:
//! - its time is at least `window` seconds older than its stream's `newest` ("placed");
//! - some held event of its stream has been held `window` processing seconds ("due",
//!   [`RuleEngine::release_due`], also run by every `submit`);
//! - a buffer bound forces it out (counted in `forced_releases`);
//! - the caller drains everything ([`RuleEngine::release_all`]).
//!
//! **Merging the streams of one asset.** A placed or due event also waits while another
//! stream of its asset holds an older event (ties in arrival order) whose time is no more
//! than the rule set's counting span before it (the longest frequency, group-frequency,
//! if-matched or cooldown window; events further apart cannot change each other's result).
//! It never waits more than one further `window` of processing seconds: once some held
//! event of its stream has been held twice the window it is released anyway, counted in
//! `merge_expired`. Waiting never releases another stream's event before its own time, so
//! it cannot make any event late. A call returns the results of every event it released,
//! each with its token, in release order.
//!
//! **Late events.** An event is late when its time is more than `window` seconds older than
//! its stream's `newest`, or older than its stream's `released`. A late event is evaluated
//! at once, at its own time, for its direct match only: no frequency, group frequency,
//! if-matched or first-seen clause can match it, it is never added to history or to the
//! first-seen set, it neither reads nor sets a cooldown, and it does not move the clock.
//! It is returned with `late = true` and counted in `late_events` and in its stream's
//! `late_by_stream`. A backlog delivered after an outage therefore cannot make a burst that
//! did not happen (its records are counted at their own times, not squeezed together), and
//! records too far out of order to be placed cannot make or hide one either: they take no
//! part in counting.
//!
//! **Guaranteed.** Below every capacity bound and without forced or hold-expiry releases:
//! - For one machine: if every event of one source arrives no more than `window` seconds
//!   behind the newest event of that same source already submitted, then the events of
//!   that source are evaluated in event-time order and none of them is late, however far
//!   that source is behind or ahead of the machine's other sources. The source's own
//!   history, marks and cooldown stamps are kept for it however far behind it is (history
//!   of a stream is dropped only once that stream's own clock has passed it), so its events
//!   are counted among its own events at their own times; the other streams' records and
//!   firings take part only where their times fall inside its rule windows.
//! - For one asset (all its streams together): if every event arrives no more than
//!   `window` seconds behind the newest event of that asset already submitted (any stream),
//!   the asset's events are evaluated in event-time order across its streams (ties in
//!   arrival order), unless a merge limit ran out first. Two events of different streams
//!   further apart than the counting span may leave in either order, which changes no
//!   frequency, group-frequency, if-matched or cooldown result, only which of the two is
//!   first-seen. So each counting result is exactly the one the same events would get in
//!   time order, and a counting rule fed by two sources of one machine counts them together
//!   as before. This is the old per-asset guarantee, kept.
//! - With `window = 0` every non-late event is evaluated immediately, so for events
//!   submitted in nondecreasing time overall the results equal [`RuleEngine::evaluate`]
//!   with the event time as the clock.
//!
//! **Streams further apart than the window.** When one stream of an asset is behind
//! another by more than the window (a reader catching up), the two are released in their
//! own orders, interleaved by arrival. Counting state then sees the asset's events in
//! release order: an event counts the asset's retained records of every stream whose time
//! lies in its window and that were released before it. History of an asset is kept in
//! event-time order, so a stream far behind is not cut off by newer records of another
//! stream. Up to [`STREAM_HORIZON`] seconds of lag, while the lagging stream is active (it
//! holds events, or submitted one within the last `window` processing seconds), the other
//! streams' records are kept until it has passed them too, so its events count them as the
//! global order would. What is not counted: the ahead stream's events were evaluated before
//! the lagging stream's older events existed, so a burst split across the two whose newest
//! members are in the ahead stream is found only if a lagging-stream event's own window
//! holds enough of it. Beyond the horizon (or after the lagging stream was idle) the other
//! streams' records expire on their own clocks and the lagging stream counts its own
//! records only. Rule-wide cooldowns are stamped by every firing; an event of a named
//! stream is held back by any of the last [`COOLDOWN_STAMPS`] firings of the rule within
//! `ignore_seconds` on either side of it, so a stream behind the others still cools down
//! among its own firings. First-seen is decided in release order.
//!
//! **Not guaranteed.**
//! - A straggler that arrives after the event it should precede was released (by hold
//!   expiry, a merge limit, a forced release or a drain) is late within its stream, or
//!   counted out of order across streams. Hold expiry is in processing seconds: a stall of
//!   the caller longer than `window` releases early.
//! - Between assets there is no common order: each asset is released in its own order.
//!   State that deliberately spans assets (rule-wide cooldowns, the first-seen set, the
//!   global history ceiling) sees events in release order, so when two assets touch the
//!   same cooldown or first-seen tuple within a window, which one is named first may
//!   differ from global time order. A cooldown stamp from an asset whose clock is ahead
//!   suppresses others only within `ignore_seconds` on either side of it.
//! - Event times are clamped to the manager's processing time (`ahead = true`), so a
//!   device with a clock far in the future cannot push its own clock ahead and make every
//!   later record late; a device whose clock is behind is judged on its own clock. A
//!   source whose entries are backdated moves only its own stream's clock.
//! - Held events are not part of the snapshot. After a restart the caller must submit
//!   again every record it has no result for (see [`RuleEngine::oldest_pending_token`]).
//!   The named streams' clocks, the stream of each history record and the extra cooldown
//!   stamps are not saved either (an older build refuses a member it does not know): after
//!   a restart each named stream starts without a clock, so for its first events it cannot
//!   tell a record older than what it judged before the restart (such a record is counted
//!   at its own time instead of being late), restored history is kept until every active
//!   stream has passed it, and a stream behind may fire a cooldown rule once more.
//! - Capacity: when a bound is hit, loss is visible (`forced_releases`,
//!   `asset_evictions`, `coverage_gaps`) but correlation is not guaranteed.
//!
//! **Early release is not always a fault.** When a buffer bound pushes the oldest held
//! event of a stream out early (`forced`, and `released_early` when it was the buffer and
//! not an asset eviction), nothing is lost as long as no event that arrives afterwards is
//! older than it: a source that delivers a burst in order is only judged a little sooner.
//! The engine therefore also notes, per stream, the newest time it released early. A later
//! event that is late only because it is older than that time (it is within the window of
//! its stream's newest, so without the early release it would have been placed) is marked
//! `order_lost` and counted in `order_lost`. Those are the events that were judged without
//! their place in the order. `forced_releases` keeps its old meaning for existing callers.
//!
//! **Burst hold (off by default).** [`RuleEngine::with_burst_hold`] sets `N` seconds. The
//! per-asset and total size bounds above then become soft: an event over them is released
//! early only if it has been held more than `N` processing seconds, or if a larger hard
//! bound is reached ([`BURST_EVENTS_PER_ASSET`], [`BURST_ASSET_BYTES`], [`BURST_EVENTS`],
//! [`BURST_BYTES`]). When the total bound is over, the asset holding the most bytes gives
//! up the oldest event of its heaviest stream, so a quiet machine is not pushed out by a
//! noisy one. Setting `N` to the reorder window or more means the soft bounds never force
//! anything. Without the setting every bound behaves exactly as before.
//!
//! **Bounds.** At most [`EVENT_ASSETS`] asset clocks (the least recently active one is
//! evicted with its history, counted as a coverage gap), each with at most
//! [`STREAMS_PER_ASSET`] stream clocks of a few words (about 64 bytes each, so at most
//! about 100 KiB of clocks in all). At most [`REORDER_EVENTS`] held events and
//! [`REORDER_BYTES`] charged bytes in total, [`REORDER_EVENTS_PER_ASSET`] and
//! [`REORDER_ASSET_BYTES`] per asset: the per-asset bounds (and the burst hold's) count the
//! sum over the asset's streams, and when one is over, the oldest event of the asset's
//! heaviest stream (most held bytes) leaves early, so a flood in one stream does not push
//! out the machine's quieter streams first. History, first-seen and cooldowns keep the
//! engine's existing limits unchanged, plus at most [`COOLDOWN_STAMPS`] stamps per rule.
//! `window` is at most [`REORDER_MAX_SECONDS`].
use super::{RULE_EVENT_BYTES, RuleEngine, RuleEvent, RuleMatch};
use crate::Error;
use std::collections::BTreeMap;

/// Largest reorder window an engine accepts, in seconds.
pub const REORDER_MAX_SECONDS: u64 = 3600;
/// The manager's clock may go back this far and the time before still counts. Further back, what
/// is held and kept moves back with it (see [`RuleEngine::release_due`]).
pub const CLOCK_STEP_SECONDS: u64 = REORDER_MAX_SECONDS;
/// Asset clocks kept at once.
pub const EVENT_ASSETS: usize = 256;
/// Held events across all assets.
pub const REORDER_EVENTS: usize = 512;
/// Held events per asset.
pub const REORDER_EVENTS_PER_ASSET: usize = 128;
/// Charged bytes of held events across all assets (conservative, like history charges).
pub const REORDER_BYTES: usize = 1024 * 1024;
/// Charged bytes of held events per asset; always room for one largest event.
pub const REORDER_ASSET_BYTES: usize = 256 * 1024;
const _: () = assert!(REORDER_ASSET_BYTES >= RULE_EVENT_BYTES * 2);
/// Burst hold: held events per asset that are never pushed out early by size.
pub const BURST_EVENTS_PER_ASSET: usize = 4096;
/// Burst hold: charged bytes per asset (4 MiB), the ceiling one machine can take.
pub const BURST_ASSET_BYTES: usize = 4 * 1024 * 1024;
/// Burst hold: held events across all assets.
pub const BURST_EVENTS: usize = 8192;
/// Burst hold: charged bytes across all assets (16 MiB).
pub const BURST_BYTES: usize = 16 * 1024 * 1024;
const _: () = assert!(BURST_ASSET_BYTES >= REORDER_ASSET_BYTES && BURST_BYTES >= BURST_ASSET_BYTES);
/// Stream clocks per asset: the unnamed stream of [`RuleEngine::submit`] and the five
/// named ones of [`EventStream`].
pub const STREAMS_PER_ASSET: usize = 6;
/// Names of the streams, by index: the unnamed stream first, then [`EventStream`] in order.
/// `late_by_stream` uses the same order.
pub const STREAM_NAMES: [&str; STREAMS_PER_ASSET] = ["unnamed", "journal", "audit", "fim", "tail", "other"];
/// Largest lag, in event seconds behind its asset's newest stream, for which an active
/// stream keeps the other streams' records retained until it has passed them.
pub const STREAM_HORIZON: u64 = 3600;
/// Recent firing times kept per rule for cooldowns judged out of order.
pub const COOLDOWN_STAMPS: usize = 8;

/// The stream of an asset an event came from. The caller takes it from the authenticated
/// envelope's source, never from the record's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventStream {
    Journal,
    Audit,
    Fim,
    Tail,
    /// Every other source (health, canary, gaps, ...) and any name not listed.
    Other,
}

impl EventStream {
    /// The stream for a source name. An unknown name is [`EventStream::Other`], so the
    /// number of streams per asset stays fixed whatever a caller passes.
    pub fn named(source: &str) -> Self {
        match source {
            "journal" => Self::Journal,
            "audit" => Self::Audit,
            "fim" => Self::Fim,
            "tail" => Self::Tail,
            _ => Self::Other,
        }
    }
    /// The stream's name as in [`STREAM_NAMES`].
    pub fn name(self) -> &'static str {
        STREAM_NAMES.get(self.lane()).copied().unwrap_or("other")
    }
    fn lane(self) -> usize {
        match self {
            Self::Journal => 1,
            Self::Audit => 2,
            Self::Fim => 3,
            Self::Tail => 4,
            Self::Other => 5,
        }
    }
}

/// The stream index of the unnamed stream ([`RuleEngine::submit`]).
const UNNAMED: usize = 0;

/// Why an event is being released.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Release {
    /// Placed in order, or its hold ran out, or a drain.
    Normal,
    /// Placed or due, but released while another stream of its asset still held an older
    /// event, because the merge limit ran out.
    MergeLimit,
    /// A size bound of the buffer pushed it out.
    BufferFull,
    /// Its asset clock is being evicted.
    Eviction,
}

/// One stream's event-time clock.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Lane {
    pub(crate) newest: u64,
    pub(crate) released: Option<u64>,
    /// Newest event time of this stream released early because the buffer was full. Not
    /// saved: it only matters for events that arrive soon after.
    pub(crate) early: Option<u64>,
    /// Processing time of the last event submitted to this stream.
    pub(crate) arrived: u64,
    /// Events of this stream held now.
    pub(crate) held: usize,
}

/// One asset's clocks: one per stream that has been used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AssetClock {
    pub(crate) asset: String,
    /// Arrival sequence of the last event submitted for this asset (recency for eviction).
    pub(crate) active: u64,
    pub(crate) lanes: [Option<Lane>; STREAMS_PER_ASSET],
}

impl AssetClock {
    /// The single clock an older build keeps for the whole asset: newest admitted and
    /// newest released over all streams. With only the unnamed stream this is that
    /// stream's clock exactly.
    pub(crate) fn combined(&self) -> (u64, Option<u64>) {
        self.lanes.iter().flatten().fold((0, None), |(newest, released), l| {
            (newest.max(l.newest), released.max(l.released))
        })
    }
}

struct Held {
    token: u64,
    seq: u64,
    asset: String,
    lane: usize,
    fields: Vec<(String, String)>,
    at: u64,
    deadline: u64,
    /// Processing time at which it was submitted.
    arrived: u64,
    ahead: bool,
    charge: usize,
}

/// Event-time state of an engine built with [`RuleEngine::with_event_time`].
pub(crate) struct EventClock {
    pub(crate) window: u64,
    /// Longest window of any counting clause of the rule set: events of two streams further
    /// apart than this cannot change each other's result, so they never wait for each other.
    span: u64,
    /// Burst hold seconds; `None` is off.
    pub(crate) burst: Option<u64>,
    pub(crate) assets: Vec<AssetClock>,
    held: Vec<Held>,
    held_bytes: usize,
    seq: u64,
    processing: u64,
    pub(crate) counters: EventTimeCounters,
}

/// Lifetime counters of the event-time path; the first four are kept in the snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventTimeCounters {
    /// Events evaluated late (direct match only, no counting), all streams.
    pub late_events: u64,
    /// Events released before their time because a buffer bound was reached.
    pub forced_releases: u64,
    /// Asset clocks evicted because [`EVENT_ASSETS`] was reached.
    pub asset_evictions: u64,
    /// Events whose time was after the manager's processing time and was clamped to it.
    pub ahead_events: u64,
    /// Events released early because the buffer was full (a subset of `forced_releases`:
    /// asset evictions are not in it). Not a fault by itself.
    pub released_early: u64,
    /// Events that arrived out of order behind an early release and were judged without
    /// their place in the order. Also counted in `late_events`.
    pub order_lost: u64,
    /// Events released while another stream of their asset still held an older event
    /// within the counting span, because they had waited the merge limit. Those two were
    /// counted in release order, not time order. Not saved.
    pub merge_expired: u64,
    /// `late_events` by stream, in [`STREAM_NAMES`] order. Not saved: after a restart the
    /// sum restarts at zero while `late_events` continues.
    pub late_by_stream: [u64; STREAMS_PER_ASSET],
}

/// The stream furthest behind the newest stream of its own asset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamLag {
    pub asset: String,
    /// Its name, as in [`STREAM_NAMES`].
    pub stream: &'static str,
    /// Event seconds between its newest event and the newest event of its asset's newest
    /// stream.
    pub behind: u64,
}

/// The result for one submitted event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimedResult {
    /// The caller's token, as submitted.
    pub token: u64,
    /// The event time it was evaluated at (after clamping to processing time).
    pub event_seconds: u64,
    /// Evaluated for its direct match only; took no part in counting.
    pub late: bool,
    /// Its submitted time was after the manager's processing time.
    pub ahead: bool,
    /// Released early by a buffer bound or an asset eviction.
    pub forced: bool,
    /// Released early because the buffer was full (not an asset eviction). `forced` is
    /// also true.
    pub released_early: bool,
    /// Late only because an early release already passed its place; `late` is also true.
    pub order_lost: bool,
    pub matched: Option<RuleMatch>,
}

impl EventClock {
    fn new(window: u64, span: u64) -> Self {
        Self {
            window,
            span,
            burst: None,
            assets: Vec::new(),
            held: Vec::new(),
            held_bytes: 0,
            seq: 0,
            processing: 0,
            counters: EventTimeCounters::default(),
        }
    }
    pub(crate) fn is_pristine(&self) -> bool {
        self.assets.is_empty() && self.held.is_empty() && self.counters == EventTimeCounters::default()
    }
    pub(crate) fn restore_assets(&mut self, assets: Vec<AssetClock>, counters: EventTimeCounters) {
        self.seq = assets.iter().map(|a| a.active).max().unwrap_or(0);
        self.assets = assets;
        self.counters = counters;
    }
    fn clock(&self, asset: &str) -> Option<&AssetClock> {
        self.assets.iter().find(|a| a.asset == asset)
    }
    fn clock_mut(&mut self, asset: &str) -> Option<&mut AssetClock> {
        self.assets.iter_mut().find(|a| a.asset == asset)
    }
    fn lane(&self, asset: &str, lane: usize) -> Option<&Lane> {
        self.clock(asset).and_then(|c| c.lanes.get(lane)).and_then(Option::as_ref)
    }
    fn lane_mut(&mut self, asset: &str, lane: usize) -> Option<&mut Lane> {
        self.clock_mut(asset).and_then(|c| c.lanes.get_mut(lane)).and_then(Option::as_mut)
    }
    fn asset_held(&self, asset: &str) -> (usize, usize) {
        self.held.iter().filter(|h| h.asset == asset).fold((0, 0), |(n, b), h| (n + 1, b + h.charge))
    }
    /// Index of the oldest held event of `asset` over all its streams (event time, then
    /// arrival). It is always also the oldest of its own stream.
    fn oldest_of(&self, asset: &str) -> Option<usize> {
        self.held
            .iter()
            .enumerate()
            .filter(|(_, h)| h.asset == asset)
            .min_by_key(|(_, h)| (h.at, h.seq))
            .map(|(i, _)| i)
    }
    /// Index of the oldest held event of one stream of `asset`.
    fn oldest_in(&self, asset: &str, lane: usize) -> Option<usize> {
        self.held
            .iter()
            .enumerate()
            .filter(|(_, h)| h.asset == asset && h.lane == lane)
            .min_by_key(|(_, h)| (h.at, h.seq))
            .map(|(i, _)| i)
    }
    /// The stream of `asset` holding the most bytes (ties: the lowest index).
    fn heaviest_lane(&self, asset: &str) -> Option<usize> {
        let mut per = [0usize; STREAMS_PER_ASSET];
        for h in self.held.iter().filter(|h| h.asset == asset) {
            if let Some(b) = per.get_mut(h.lane) {
                *b += h.charge;
            }
        }
        let mut best: Option<(usize, usize)> = None;
        for (lane, bytes) in per.into_iter().enumerate() {
            if bytes > 0 && best.is_none_or(|(_, b)| bytes > b) {
                best = Some((lane, bytes));
            }
        }
        best.map(|(lane, _)| lane)
    }
    /// The oldest held event of the heaviest stream of `asset`: the one a size bound
    /// pushes out. With one stream it is the asset's oldest held event.
    fn victim_of(&self, asset: &str) -> Option<usize> {
        self.heaviest_lane(asset).and_then(|lane| self.oldest_in(asset, lane))
    }
    /// A stream counts as active while it holds events or submitted one within the last
    /// `window` processing seconds.
    fn is_active(&self, lane: &Lane) -> bool {
        lane.held > 0 || lane.arrived.saturating_add(self.window) >= self.processing
    }
    /// The event that may leave `asset` now, if any, and whether it leaves only because the
    /// merge limit ran out. Candidates are the oldest held event of each stream that is
    /// placed or due; one waits while another stream of the asset holds an older event
    /// within the counting span, unless its stream is overdue (some held event of it has
    /// waited twice the window). Of the candidates, the oldest leaves first.
    fn next_releasable(&self, asset: &str) -> Option<(usize, bool)> {
        let now = self.processing;
        // Per stream: oldest held index, any due, any overdue.
        #[derive(Clone, Copy, Default)]
        struct Head {
            oldest: Option<usize>,
            due: bool,
            overdue: bool,
        }
        let mut heads = [Head::default(); STREAMS_PER_ASSET];
        for (i, h) in self.held.iter().enumerate().filter(|(_, h)| h.asset == asset) {
            let Some(head) = heads.get_mut(h.lane) else { continue };
            if head.oldest.and_then(|j| self.held.get(j)).is_none_or(|o| (h.at, h.seq) < (o.at, o.seq)) {
                head.oldest = Some(i);
            }
            head.due |= h.deadline <= now;
            head.overdue |= h.deadline.saturating_add(self.window) <= now;
        }
        // With one stream holding events nothing can wait for another.
        let several = heads.iter().filter(|h| h.oldest.is_some()).count() > 1;
        let mut best: Option<(u64, u64, usize, bool)> = None;
        for (lane, head) in heads.iter().enumerate() {
            let Some(i) = head.oldest else { continue };
            let Some(h) = self.held.get(i) else { continue };
            let newest = self.lane(asset, lane).map_or(0, |l| l.newest);
            let placed = h.at.saturating_add(self.window) <= newest;
            if !placed && !head.due {
                continue;
            }
            let blocked = several
                && self.held.iter().any(|g| {
                    g.asset == asset
                        && g.lane != lane
                        && (g.at, g.seq) < (h.at, h.seq)
                        && h.at.saturating_sub(g.at) <= self.span
                });
            if blocked && !head.overdue {
                continue;
            }
            if best.is_none_or(|(at, seq, _, _)| (h.at, h.seq) < (at, seq)) {
                best = Some((h.at, h.seq, i, blocked));
            }
        }
        best.map(|(_, _, i, blocked)| (i, blocked))
    }
    /// The time below which `asset`'s history records of each stream may be dropped, after
    /// stream `releasing` has released an event. A record of stream `s` is kept while its
    /// window has not ended for `s` itself, nor for any active stream of the asset that is
    /// no more than [`STREAM_HORIZON`] behind the asset's newest released stream (the stream
    /// releasing now always counts). Restored records, whose stream is not known, use the
    /// second bound only. With one stream both are the released event's time.
    fn floors(&self, asset: &str, releasing: usize) -> ([Option<u64>; STREAMS_PER_ASSET], Option<u64>) {
        let mut own = [None; STREAMS_PER_ASSET];
        let Some(clock) = self.clock(asset) else { return (own, None) };
        let top = clock.lanes.iter().flatten().map(|l| self.lane_floor(l)).max().unwrap_or(0);
        let mut cross: Option<u64> = None;
        for (lane, l) in clock.lanes.iter().enumerate() {
            let Some(l) = l else { continue };
            let floor = self.lane_floor(l);
            if let Some(slot) = own.get_mut(lane) {
                *slot = Some(floor);
            }
            let counts = lane == releasing || (self.is_active(l) && floor.saturating_add(STREAM_HORIZON) >= top);
            if counts {
                cross = Some(cross.map_or(floor, |c| c.min(floor)));
            }
        }
        (own, cross)
    }
    /// The oldest time a further event of this stream can have without being late: its
    /// `released`, or before anything is released, `window` before its newest.
    fn lane_floor(&self, lane: &Lane) -> u64 {
        lane.released.unwrap_or(lane.newest.saturating_sub(self.window))
    }
}

impl EventClock {
    /// Before the manager's clock goes back: the time each asset's counting had come to, taking
    /// its clock to have run on with the manager's since its last event. Of several streams the
    /// furthest behind that still counts (as in [`Self::floors`]), and no event held is before it.
    fn reached(&self) -> BTreeMap<&str, u64> {
        let mut out = BTreeMap::new();
        for a in &self.assets {
            let time = |l: &Lane| {
                l.newest.saturating_add(self.processing.saturating_sub(l.arrived)).min(self.processing)
            };
            let top = a.lanes.iter().flatten().map(time).max().unwrap_or(self.processing);
            let active = a.lanes.iter().flatten().filter(|l| self.is_active(l)).map(time);
            let least = active.filter(|t| t.saturating_add(STREAM_HORIZON) >= top).min().unwrap_or(top);
            out.insert(a.asset.as_str(), least);
        }
        for h in &self.held {
            if let Some(t) = out.get_mut(h.asset.as_str()).filter(|t| h.at.saturating_add(STREAM_HORIZON) >= **t) {
                *t = (*t).min(h.at);
            }
        }
        out
    }
    /// The manager's clock went back to `now`: no hold, stream clock or event stays ahead of it.
    fn step_back(&mut self, now: u64) {
        self.processing = now;
        for h in &mut self.held {
            h.at = h.at.min(now);
            h.arrived = h.arrived.min(now);
            h.deadline = h.deadline.min(now.saturating_add(self.window));
        }
        for lane in self.assets.iter_mut().flat_map(|a| &mut a.lanes).flatten() {
            lane.newest = lane.newest.min(now);
            lane.released = lane.released.map(|t| t.min(now));
            lane.early = lane.early.map(|t| t.min(now));
            lane.arrived = lane.arrived.min(now);
        }
    }
    fn aged(&self, index: usize) -> bool {
        match (self.burst, self.held.get(index)) {
            (Some(n), Some(h)) => self.processing.saturating_sub(h.arrived) > n,
            _ => true,
        }
    }
    /// The asset with the most held bytes (ties: the first by name).
    fn heaviest(&self) -> Option<&str> {
        let mut per: BTreeMap<&str, usize> = BTreeMap::new();
        for h in &self.held {
            *per.entry(h.asset.as_str()).or_default() += h.charge;
        }
        per.into_iter().fold(None, |best: Option<(&str, usize)>, (a, b)| match best {
            Some((_, bb)) if bb >= b => best,
            _ => Some((a, b)),
        })
        .map(|(a, _)| a)
    }
    /// Which held event a size bound pushes out now, if any. Only ever the oldest of one
    /// stream of an asset. Without the burst hold and with one stream per asset this is
    /// exactly the original rule.
    fn bound_victim(&self, asset: &str) -> Option<usize> {
        let (n, bytes) = self.asset_held(asset);
        if self.burst.is_none() {
            return if n > REORDER_EVENTS_PER_ASSET || bytes > REORDER_ASSET_BYTES {
                self.victim_of(asset)
            } else if self.held.len() > REORDER_EVENTS || self.held_bytes > REORDER_BYTES {
                self.held.iter().min_by_key(|h| (h.deadline, h.seq)).and_then(|h| self.oldest_in(&h.asset, h.lane))
            } else {
                None
            };
        }
        if n > BURST_EVENTS_PER_ASSET || bytes > BURST_ASSET_BYTES {
            return self.victim_of(asset);
        }
        let over_soft = n > REORDER_EVENTS_PER_ASSET || bytes > REORDER_ASSET_BYTES;
        if let Some(i) = self.victim_of(asset).filter(|i| over_soft && self.aged(*i)) {
            return Some(i);
        }
        let hard = self.held.len() > BURST_EVENTS || self.held_bytes > BURST_BYTES;
        if hard || self.held.len() > REORDER_EVENTS || self.held_bytes > REORDER_BYTES {
            let heavy = self.heaviest()?;
            return self.victim_of(heavy).filter(|i| hard || self.aged(*i));
        }
        None
    }
}

fn charge(asset: &str, fields: &BTreeMap<&str, &str>) -> usize {
    256 + asset.len() + fields.iter().map(|(k, v)| 64 + k.len() + v.len()).sum::<usize>()
}

impl RuleEngine {
    /// Switch a fresh engine to event time with a reorder window of `window` seconds
    /// (`0..=REORDER_MAX_SECONDS`). Must be called before any event, restore or seed.
    pub fn with_event_time(mut self, window: u64) -> Result<Self, Error> {
        if window > REORDER_MAX_SECONDS || !self.is_pristine() {
            return Err(Error::InvalidLimits);
        }
        let span = self.counting_span();
        self.event = Some(EventClock::new(window, span));
        Ok(self)
    }

    /// Turn on the burst hold (see the module documentation): size bounds become soft for
    /// events held no more than `seconds` processing seconds, up to larger hard bounds.
    /// `0` leaves it off. Needs an event-time engine, before any event, restore or seed.
    pub fn with_burst_hold(mut self, seconds: u64) -> Result<Self, Error> {
        if seconds > REORDER_MAX_SECONDS || !self.is_pristine() {
            return Err(Error::InvalidLimits);
        }
        let Some(clock) = self.event.as_mut() else { return Err(Error::InvalidLimits) };
        clock.burst = (seconds > 0).then_some(seconds);
        Ok(self)
    }

    /// The burst hold in seconds, when on.
    pub fn burst_hold(&self) -> Option<u64> {
        self.event.as_ref().and_then(|c| c.burst)
    }

    /// The reorder window, when this engine runs on event time.
    pub fn event_window(&self) -> Option<u64> {
        self.event.as_ref().map(|c| c.window)
    }

    /// The longest window of any counting clause (frequency, group frequency, if-matched,
    /// cooldown) of the rule set, when this engine runs on event time: events of two
    /// streams of one asset further apart than this never wait for each other.
    pub fn counting_span_seconds(&self) -> Option<u64> {
        self.event.as_ref().map(|c| c.span)
    }

    /// Event-time counters; `None` on a compatibility engine.
    pub fn event_time_counters(&self) -> Option<EventTimeCounters> {
        self.event.as_ref().map(|c| c.counters)
    }

    /// The active stream furthest behind the newest active stream of its own asset (see
    /// the module documentation for "active"), over all assets; `None` when no asset has
    /// two active streams apart. A large value is a reader catching up or stuck.
    pub fn stream_lag(&self) -> Option<StreamLag> {
        let clock = self.event.as_ref()?;
        let mut best: Option<StreamLag> = None;
        for a in &clock.assets {
            let active: Vec<(usize, &Lane)> = a
                .lanes
                .iter()
                .enumerate()
                .filter_map(|(i, l)| l.as_ref().map(|l| (i, l)))
                .filter(|(_, l)| clock.is_active(l))
                .collect();
            let Some(top) = active.iter().map(|(_, l)| l.newest).max() else { continue };
            for (lane, l) in &active {
                let behind = top - l.newest;
                if behind > 0 && best.as_ref().is_none_or(|b| behind > b.behind) {
                    let stream = STREAM_NAMES.get(*lane).copied().unwrap_or("other");
                    best = Some(StreamLag { asset: a.asset.clone(), stream, behind });
                }
            }
        }
        best
    }

    /// Charged bytes of the held events (the same conservative charge the bounds use).
    pub fn pending_bytes(&self) -> usize {
        self.event.as_ref().map_or(0, |c| c.held_bytes)
    }

    /// Held events (submitted, not yet evaluated).
    pub fn pending_len(&self) -> usize {
        self.event.as_ref().map_or(0, |c| c.held.len())
    }

    /// The smallest token still held. A caller that saves its position must not move it
    /// past this token, since held events are not part of the snapshot.
    pub fn oldest_pending_token(&self) -> Option<u64> {
        self.event.as_ref().and_then(|c| c.held.iter().map(|h| h.token).min())
    }

    /// Submit one event at its own time, in the unnamed stream of its asset. See the module
    /// documentation for the exact guarantee. Returns the results of every event released
    /// by this call (possibly none, possibly including this one). An invalid event is
    /// refused before anything changes; an engine not built for event time refuses with
    /// `InvalidLimits`. Used alone, it behaves exactly as before streams existed.
    pub fn submit(
        &mut self,
        token: u64,
        event: &RuleEvent<'_>,
        event_seconds: u64,
        processing_seconds: u64,
    ) -> Result<Vec<TimedResult>, Error> {
        self.submit_lane(token, event, UNNAMED, event_seconds, processing_seconds)
    }

    /// As [`RuleEngine::submit`], in the named `stream` of the event's asset: ordering and
    /// lateness are judged on that stream's own clock (see the module documentation).
    pub fn submit_in(
        &mut self,
        token: u64,
        event: &RuleEvent<'_>,
        stream: EventStream,
        event_seconds: u64,
        processing_seconds: u64,
    ) -> Result<Vec<TimedResult>, Error> {
        self.submit_lane(token, event, stream.lane(), event_seconds, processing_seconds)
    }

    fn submit_lane(
        &mut self,
        token: u64,
        event: &RuleEvent<'_>,
        lane: usize,
        event_seconds: u64,
        processing_seconds: u64,
    ) -> Result<Vec<TimedResult>, Error> {
        if self.event.is_none() || lane >= STREAMS_PER_ASSET {
            return Err(Error::InvalidLimits);
        }
        event.validate()?;
        if event_seconds > i64::MAX as u64 || processing_seconds > i64::MAX as u64 {
            return Err(Error::Boundary);
        }
        let mut out = self.release_due(processing_seconds)?;
        let Some(clock) = self.event.as_mut() else { return Err(Error::InvalidLimits) };
        let processing = clock.processing;
        let window = clock.window;
        let ahead = event_seconds > processing;
        let at = event_seconds.min(processing);
        if ahead {
            clock.counters.ahead_events = clock.counters.ahead_events.saturating_add(1);
        }
        clock.seq = clock.seq.saturating_add(1);
        let seq = clock.seq;
        let late = clock
            .lane(event.asset, lane)
            .is_some_and(|c| at.saturating_add(window) < c.newest || c.released.is_some_and(|r| at < r));
        if late {
            clock.counters.late_events = clock.counters.late_events.saturating_add(1);
            if let Some(n) = clock.counters.late_by_stream.get_mut(lane) {
                *n = n.saturating_add(1);
            }
            // Within the window of the newest, so only an earlier release put it behind.
            let order_lost = clock
                .lane(event.asset, lane)
                .is_some_and(|c| at.saturating_add(window) >= c.newest && c.early.is_some_and(|m| at < m));
            if order_lost {
                clock.counters.order_lost = clock.counters.order_lost.saturating_add(1);
            }
            if let Some(c) = clock.clock_mut(event.asset) {
                c.active = seq;
            }
            if let Some(l) = clock.lane_mut(event.asset, lane) {
                l.arrived = processing;
            }
            let matched = self.decide(event, at, false)?;
            out.push(TimedResult { token, event_seconds: at, late: true, ahead, forced: false, released_early: false, order_lost, matched });
            return Ok(out);
        }
        if self.event.as_ref().is_some_and(|c| c.clock(event.asset).is_none()) {
            self.make_room_for_asset(&mut out)?;
        }
        let Some(clock) = self.event.as_mut() else { return Err(Error::InvalidLimits) };
        let fresh = Lane { newest: at, released: None, early: None, arrived: processing, held: 1 };
        match clock.clock_mut(event.asset) {
            Some(c) => {
                c.active = seq;
                match c.lanes.get_mut(lane) {
                    Some(Some(l)) => {
                        l.newest = l.newest.max(at);
                        l.arrived = processing;
                        l.held += 1;
                    }
                    Some(slot) => *slot = Some(fresh),
                    None => return Err(Error::InvalidLimits),
                }
            }
            None => {
                let mut lanes: [Option<Lane>; STREAMS_PER_ASSET] = Default::default();
                if let Some(slot) = lanes.get_mut(lane) {
                    *slot = Some(fresh);
                }
                clock.assets.push(AssetClock { asset: event.asset.to_owned(), active: seq, lanes });
            }
        }
        let held = Held {
            token,
            seq,
            asset: event.asset.to_owned(),
            lane,
            fields: event.fields.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
            at,
            deadline: processing.saturating_add(window),
            arrived: processing,
            ahead,
            charge: charge(event.asset, &event.fields),
        };
        clock.held_bytes += held.charge;
        clock.held.push(held);
        // Bounds: per asset first, then in total. Only ever the oldest held event of one
        // stream leaves early, so release order inside a stream is kept.
        loop {
            let Some(clock) = self.event.as_ref() else { return Err(Error::InvalidLimits) };
            let Some(index) = clock.bound_victim(event.asset) else { break };
            self.release_index(index, Release::BufferFull, &mut out)?;
        }
        // Everything placed in its stream (and not waiting for another stream) leaves now.
        self.settle(event.asset, &mut out)?;
        Ok(out)
    }

    /// Release every event of `asset` that may leave now, oldest first.
    fn settle(&mut self, asset: &str, out: &mut Vec<TimedResult>) -> Result<(), Error> {
        loop {
            let Some(clock) = self.event.as_ref() else { return Err(Error::InvalidLimits) };
            let Some((index, merge)) = clock.next_releasable(asset) else { return Ok(()) };
            self.release_index(index, if merge { Release::MergeLimit } else { Release::Normal }, out)?;
        }
    }

    /// Release every held event whose hold of `window` processing seconds has run out
    /// (with the older held events of its stream), unless it still waits for an older
    /// event of another stream of its asset (see the module documentation). A processing
    /// time older than one seen before is treated as that earlier time, unless it is more
    /// than [`CLOCK_STEP_SECONDS`] older: then the manager's clock was wrong and has been set
    /// right, and waiting for it to catch up would leave events unjudged all that time. The
    /// times ahead of it are pulled back to it, as a restart does, except that history already
    /// expired by the old clock, and cooldowns dated ahead of the new one, are dropped.
    pub fn release_due(&mut self, processing_seconds: u64) -> Result<Vec<TimedResult>, Error> {
        let mut out = Vec::new();
        let Some(clock) = self.event.as_mut() else { return Err(Error::InvalidLimits) };
        if processing_seconds > i64::MAX as u64 {
            return Err(Error::Boundary);
        }
        let old = clock.processing;
        if old.saturating_sub(processing_seconds) > CLOCK_STEP_SECONDS {
            // Pulled back, it would get a whole window again. What an asset's own clock had not
            // passed is kept, as a restart keeps it.
            let reached = clock.reached();
            self.history.retain(|h| {
                h.time <= processing_seconds || h.expires >= reached.get(h.asset.as_str()).copied().unwrap_or(old)
            });
            clock.step_back(processing_seconds);
            for h in self.history.iter_mut().filter(|h| h.time > processing_seconds) {
                h.expires = processing_seconds.saturating_add(h.expires.saturating_sub(h.time));
                h.time = processing_seconds;
            }
            // Pulled back, a firing would hold back those of now, however long ago it was.
            self.ignored.retain(|_, at| *at <= processing_seconds);
            self.stamps.retain(|_, stamps| {
                stamps.retain(|at| *at <= processing_seconds);
                !stamps.is_empty()
            });
            // The counts stay; only what was left of the window goes on.
            for loss in self.key_losses.values_mut().filter(|l| l.last_second > processing_seconds) {
                let left = loss.until.saturating_sub(old);
                loss.last_second = processing_seconds;
                loss.until = processing_seconds.saturating_add(left).saturating_sub(u64::from(left == 0));
            }
        } else {
            clock.processing = clock.processing.max(processing_seconds);
        }
        let now = clock.processing;
        loop {
            let Some(clock) = self.event.as_ref() else { return Err(Error::InvalidLimits) };
            // The asset of the earliest due event first (the order before streams); only if
            // it must wait for another stream are the other assets with due events tried.
            let Some(first) = clock.held.iter().filter(|h| h.deadline <= now).min_by_key(|h| (h.deadline, h.seq)) else {
                break;
            };
            let mut pick = clock.next_releasable(&first.asset);
            if pick.is_none() {
                let mut due: Vec<(u64, u64, &str)> = clock
                    .held
                    .iter()
                    .filter(|h| h.deadline <= now && h.asset != first.asset)
                    .map(|h| (h.deadline, h.seq, h.asset.as_str()))
                    .collect();
                due.sort_unstable();
                let mut tried: Vec<&str> = Vec::new();
                for (_, _, asset) in due {
                    if tried.contains(&asset) {
                        continue;
                    }
                    tried.push(asset);
                    pick = clock.next_releasable(asset);
                    if pick.is_some() {
                        break;
                    }
                }
            }
            let Some((index, merge)) = pick else { break };
            self.release_index(index, if merge { Release::MergeLimit } else { Release::Normal }, &mut out)?;
        }
        Ok(out)
    }

    /// Release every held event now, each asset in its own order across its streams
    /// (shutdown, tests).
    pub fn release_all(&mut self) -> Result<Vec<TimedResult>, Error> {
        let mut out = Vec::new();
        loop {
            let Some(clock) = self.event.as_ref() else { return Err(Error::InvalidLimits) };
            let first = clock.held.iter().min_by_key(|h| h.seq);
            let Some(index) = first.and_then(|h| clock.oldest_of(&h.asset)) else { break };
            self.release_index(index, Release::Normal, &mut out)?;
        }
        Ok(out)
    }

    /// Evict the least recently active asset clock: its held events are released first
    /// (forced, oldest first over its streams), then its clocks and its history are
    /// dropped, each loss counted.
    fn make_room_for_asset(&mut self, out: &mut Vec<TimedResult>) -> Result<(), Error> {
        let Some(clock) = self.event.as_ref() else { return Err(Error::InvalidLimits) };
        if clock.assets.len() < EVENT_ASSETS {
            return Ok(());
        }
        let Some(victim) = clock.assets.iter().min_by_key(|a| a.active).map(|a| a.asset.clone()) else {
            return Ok(());
        };
        while let Some(index) = self.event.as_ref().and_then(|c| c.oldest_of(&victim)) {
            self.release_index(index, Release::Eviction, out)?;
        }
        let owners: Vec<u32> = self.history.iter().filter(|h| h.asset == victim).map(|h| h.owner).collect();
        self.history.retain(|h| h.asset != victim);
        for owner in owners {
            self.lost(owner);
        }
        self.coverage_gaps = self.coverage_gaps.saturating_add(1);
        if let Some(clock) = self.event.as_mut() {
            clock.assets.retain(|a| a.asset != victim);
            clock.counters.asset_evictions = clock.counters.asset_evictions.saturating_add(1);
        }
        Ok(())
    }

    /// Evaluate the held event at `index`. Every caller passes the oldest held event of
    /// one stream of an asset, so a stream's events leave in event-time order.
    fn release_index(&mut self, index: usize, why: Release, out: &mut Vec<TimedResult>) -> Result<(), Error> {
        let Some(clock) = self.event.as_mut() else { return Err(Error::InvalidLimits) };
        if index >= clock.held.len() {
            return Err(Error::InvalidLimits);
        }
        let held = clock.held.swap_remove(index);
        clock.held_bytes = clock.held_bytes.saturating_sub(held.charge);
        let forced = matches!(why, Release::BufferFull | Release::Eviction);
        let early = why == Release::BufferFull;
        if forced {
            clock.counters.forced_releases = clock.counters.forced_releases.saturating_add(1);
        }
        if early {
            clock.counters.released_early = clock.counters.released_early.saturating_add(1);
        }
        if why == Release::MergeLimit {
            clock.counters.merge_expired = clock.counters.merge_expired.saturating_add(1);
        }
        if let Some(c) = clock.lane_mut(&held.asset, held.lane) {
            c.held = c.held.saturating_sub(1);
            c.released = Some(c.released.map_or(held.at, |r| r.max(held.at)));
            if early {
                c.early = Some(c.early.map_or(held.at, |m| m.max(held.at)));
            }
        }
        let (own, cross) = clock.floors(&held.asset, held.lane);
        let fields: BTreeMap<&str, &str> = held.fields.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let event = RuleEvent { asset: &held.asset, fields };
        let at = held.at;
        let cross = cross.unwrap_or(at);
        self.history.retain(|h| {
            let floor = own.get(usize::from(h.lane)).copied().flatten().map_or(cross, |r| r.min(cross));
            h.asset != held.asset || floor <= h.expires
        });
        self.lane = u8::try_from(held.lane).ok();
        let matched = self.decide(&event, at, true);
        self.lane = None;
        let matched = matched?;
        out.push(TimedResult { token: held.token, event_seconds: at, late: false, ahead: held.ahead, forced, released_early: early, order_lost: false, matched });
        Ok(())
    }
}
