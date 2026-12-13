//! The stateful collector: admission, template cache, sequence accounting, sampling and
//! normalisation. It owns all state, performs no I/O and takes time as an argument, so every path is
//! testable without a socket.

use crate::config::{FlowConfig, Limits};
use crate::decode::OptionsDraft;
use crate::error::{ParseError, Reason};
use crate::message::{Header, Parsed, TemplateSource, parse_datagram, parse_header};
use crate::model::{
    Counter, Datagram, ExporterId, FlowDirection, FlowRecord, SamplingMeta, ScopedRate, StreamKey, TimeQuality, Version,
};
use crate::sampling::{self, ENTRY_COST, Entry, SamplingCache, ScopeResolution};
use crate::sequence::{SeqEvent, SeqStats, SequenceTracker, State as SeqState, UncertainWhy, Units};
use crate::template::Template;
use crate::timeconv::{self, TimeCtx};
use spud_proto::digest::{Sha256Hex, sha256_hex};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

/// Most events reported for one call; counters keep counting beyond it.
pub const MAX_EVENTS: usize = 64;
/// An exporter entry with no datagram for this long may be replaced when the table is full.
pub const EXPORTER_QUIET_MS: u64 = 60_000;

/// Cumulative counters. Reason counters are fixed-label and monotonic.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    reasons: Vec<u64>,
    /// Datagrams offered to [`Collector::process`].
    pub datagrams: u64,
    /// Datagrams that parsed and committed.
    pub accepted: u64,
    /// Traffic records emitted.
    pub records: u64,
    /// Options Data records seen.
    pub options_records: u64,
    /// Templates installed for the first time.
    pub templates_installed: u64,
    /// Identical template refreshes.
    pub templates_refreshed: u64,
    /// Streams created.
    pub streams_created: u64,
    /// Suspected missing sequence units, retained across stream eviction.
    pub suspected_missing: u64,
    /// Gap units discarded on uncertainty or eviction, retained across stream eviction.
    pub unresolved_units: u64,
    /// Emitted records that carried no byte count (the legacy `bytes` field is zero for them).
    pub bytes_unavailable: u64,
    /// Emitted records that carried no packet count.
    pub packets_unavailable: u64,
    /// Emitted records with no direction field.
    pub direction_missing: u64,
    /// Emitted records whose direction field was present but invalid.
    pub direction_invalid: u64,
    /// Exporter entries removed (with their streams) to admit a new one: a port beyond the
    /// per-address allowance, or a full table that had a quiet entry.
    pub exporters_evicted: u64,
}

impl Stats {
    fn new() -> Self {
        Stats { reasons: vec![0; Reason::ALL.len()], ..Default::default() }
    }

    /// Counter for one reason.
    pub fn count(&self, r: Reason) -> u64 {
        self.reasons.get(r.index()).copied().unwrap_or(0)
    }

    fn bump(&mut self, r: Reason) {
        self.add(r, 1);
    }

    fn add(&mut self, r: Reason, n: u64) {
        if let Some(c) = self.reasons.get_mut(r.index()) {
            *c = c.saturating_add(n);
        }
    }

    /// `(code, count)` for every reason with a non-zero count.
    pub fn nonzero(&self) -> Vec<(&'static str, u64)> {
        Reason::ALL.iter().map(|r| (r.code(), self.count(*r))).filter(|(_, n)| *n > 0).collect()
    }
}

/// A reportable occurrence. Carries bounded identifiers only, never packet content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    /// Exporter concerned.
    pub exporter: ExporterId,
    /// Observation domain when known.
    pub domain: Option<u32>,
    /// What happened.
    pub kind: EventKind,
}

/// Event detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// The datagram was dropped.
    Dropped {
        /// Why.
        reason: Reason,
        /// Offset of the structural fault, when there is one.
        offset: Option<usize>,
    },
    /// Records were withheld for a quality reason.
    Quality {
        /// Why.
        reason: Reason,
        /// How many records.
        count: u32,
    },
    /// A template was installed.
    TemplateInstalled {
        /// Template id.
        id: u16,
    },
    /// A template layout changed (generation bumped, joins discarded).
    TemplateChanged {
        /// Template id.
        id: u16,
        /// New generation.
        generation: u32,
    },
    /// A template passed its deadline and was removed.
    TemplateExpired {
        /// Template id.
        id: u16,
    },
    /// A template could not be admitted (budget).
    TemplateRejected {
        /// Template id.
        id: u16,
    },
    /// A sequence observation worth reporting (continuity itself is not reported).
    Sequence(SeqEvent),
    /// Pending gaps timed out: suspected missing units (records for IPFIX, packets for v9).
    SuspectedMissing {
        /// Units.
        units: u64,
    },
    /// An idle stream was evicted; its templates were flushed (epoch change).
    StreamEvicted,
}

/// Result of processing one datagram.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Validated traffic records.
    pub records: Vec<FlowRecord>,
    /// Reportable events (bounded).
    pub events: Vec<Event>,
    /// Set when the whole datagram was refused.
    pub dropped: Option<Reason>,
}

fn push_event(events: &mut Vec<Event>, e: Event) {
    if events.len() < MAX_EVENTS {
        events.push(e);
    }
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    millitokens: u64,
    last_ms: u64,
    rate: u32,
    burst: u32,
}

impl Bucket {
    fn new(rate: u32, burst: u32, now_ms: u64) -> Self {
        Bucket { millitokens: u64::from(burst) * 1000, last_ms: now_ms, rate, burst }
    }

    fn take(&mut self, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.last_ms);
        self.last_ms = self.last_ms.max(now_ms);
        let cap = u64::from(self.burst) * 1000;
        self.millitokens = self.millitokens.saturating_add(elapsed.saturating_mul(u64::from(self.rate))).min(cap);
        if self.millitokens >= 1000 {
            self.millitokens -= 1000;
            true
        } else {
            false
        }
    }
}

struct ExporterState {
    bucket: Bucket,
    log: Bucket,
    streams: usize,
    last_seen_ms: u64,
}

struct Stored {
    tpl: Template,
    generation: u32,
    deadline_ms: u64,
}

struct StreamState {
    epoch: u64,
    templates: HashMap<u16, Stored>,
    sampling: SamplingCache,
    seq: SequenceTracker,
    recent: VecDeque<(u64, Sha256Hex)>,
    last_seen_ms: u64,
}

struct View<'a> {
    stream: Option<&'a StreamState>,
    now_ms: u64,
}

impl TemplateSource for View<'_> {
    fn template(&self, id: u16) -> Option<&Template> {
        self.stream?.templates.get(&id).filter(|s| s.deadline_ms > self.now_ms).map(|s| &s.tpl)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Totals {
    templates: usize,
    template_bytes: usize,
    sampling: usize,
}

/// Per-stream health snapshot (read-only).
#[derive(Clone, Copy, Debug)]
pub struct StreamHealth {
    /// Stream identity.
    pub key: StreamKey,
    /// Collector epoch of this stream (changes after an idle eviction).
    pub epoch: u64,
    /// Cached templates.
    pub templates: usize,
    /// Cached sampling descriptors.
    pub sampling: usize,
    /// Sequence tracker state.
    pub seq_state: SeqState,
    /// Next expected sequence value.
    pub expected: u32,
    /// Cumulative sequence counters.
    pub seq_stats: SeqStats,
    /// Units in gaps still inside the reorder allowance.
    pub pending_units: u64,
}

/// The collector.
pub struct Collector {
    cfg: FlowConfig,
    limits: Limits,
    streams: HashMap<StreamKey, StreamState>,
    exporters: HashMap<ExporterId, ExporterState>,
    global_bucket: Option<Bucket>,
    global_log: Option<Bucket>,
    stats: Stats,
    next_epoch: u64,
}

impl Collector {
    /// Build a collector. Nothing is bound or started.
    pub fn new(cfg: FlowConfig) -> Result<Self, crate::error::FlowError> {
        cfg.validate()?;
        let limits = cfg.limits.clone();
        Ok(Collector {
            cfg,
            limits,
            streams: HashMap::new(),
            exporters: HashMap::new(),
            global_bucket: None,
            global_log: None,
            stats: Stats::new(),
            next_epoch: 1,
        })
    }

    /// Cumulative counters.
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Active streams.
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Tracked exporters.
    pub fn exporter_count(&self) -> usize {
        self.exporters.len()
    }

    /// Cached templates across all streams.
    pub fn template_count(&self) -> usize {
        self.totals().templates
    }

    /// Cached sampling descriptors across all streams.
    pub fn sampling_count(&self) -> usize {
        self.totals().sampling
    }

    /// Sequence/template health per stream.
    pub fn stream_health(&self) -> Vec<StreamHealth> {
        let mut v: Vec<StreamHealth> = self
            .streams
            .iter()
            .map(|(k, s)| StreamHealth {
                key: *k,
                epoch: s.epoch,
                templates: s.templates.len(),
                sampling: s.sampling.len(),
                seq_state: s.seq.state(),
                expected: s.seq.expected(),
                seq_stats: s.seq.stats(),
                pending_units: s.seq.pending_units(),
            })
            .collect();
        v.sort_by_key(|h| h.key);
        v
    }

    fn totals(&self) -> Totals {
        let mut t = Totals::default();
        for s in self.streams.values() {
            t.templates += s.templates.len();
            t.template_bytes += s.templates.values().map(|x| x.tpl.cost()).sum::<usize>();
            t.sampling += s.sampling.len();
        }
        t
    }

    fn may_log(&mut self, exporter: Option<ExporterId>, now_ms: u64) -> bool {
        let l = &self.limits;
        let g = self.global_log.get_or_insert_with(|| Bucket::new(l.log_global_rate.max(1), l.log_global_rate.max(1), now_ms));
        if !g.take(now_ms) {
            return false;
        }
        match exporter.and_then(|e| self.exporters.get_mut(&e)) {
            Some(e) => e.log.take(now_ms),
            None => true,
        }
    }

    fn drop_with(
        &mut self,
        out: &mut Outcome,
        exporter: ExporterId,
        domain: Option<u32>,
        reason: Reason,
        offset: Option<usize>,
        now_ms: u64,
    ) {
        self.stats.bump(reason);
        out.dropped = Some(reason);
        push_event(&mut out.events, Event { exporter, domain, kind: EventKind::Dropped { reason, offset } });
        if self.may_log(Some(exporter), now_ms) {
            tracing::warn!(code = reason.code(), offset = offset.unwrap_or(0), "flow datagram dropped");
        }
    }

    /// Process one datagram. Never panics; every refusal is counted and returned as an event.
    pub fn process(&mut self, dg: &Datagram<'_>) -> Outcome {
        let mut out = Outcome::default();
        let exporter = ExporterId::from_socket(dg.peer);
        let now = dg.mono_ms;
        self.stats.datagrams = self.stats.datagrams.saturating_add(1);

        if dg.payload.is_empty() {
            self.drop_with(&mut out, exporter, None, Reason::Empty, None, now);
            return out;
        }
        if dg.payload.len() > self.limits.max_datagram {
            self.drop_with(&mut out, exporter, None, Reason::Oversized, None, now);
            return out;
        }
        if !self.cfg.is_allowed(exporter.ip) {
            self.drop_with(&mut out, exporter, None, Reason::NotAllowed, None, now);
            return out;
        }
        let gl = &self.limits;
        let global = self.global_bucket.get_or_insert_with(|| Bucket::new(gl.global_rate, gl.global_burst, now));
        if !global.take(now) {
            self.drop_with(&mut out, exporter, None, Reason::RateLimited, None, now);
            return out;
        }
        // The header is checked before any state is made for a new endpoint, so junk from an
        // allowed address costs nothing but this check.
        let header = match parse_header(dg.payload) {
            Ok(h) => h,
            Err(e) => {
                self.drop_with(&mut out, exporter, None, e.kind.reason(), Some(e.offset), now);
                return out;
            }
        };
        let replacement = match self.charge_exporter(exporter, now) {
            Ok(plan) => plan,
            Err(reason) => {
                self.drop_with(&mut out, exporter, None, reason, None, now);
                return out;
            }
        };

        let key = StreamKey { listener: dg.listener, exporter, version: header.version, domain: header.domain };

        // Exact-duplicate suppression: full datagram digest plus stream identity.
        let digest = sha256_hex(dg.payload);
        if let Some(s) = self.streams.get_mut(&key) {
            let window = self.limits.dedup_window_ms;
            s.recent.retain(|(t, _)| now.saturating_sub(*t) < window);
            if s.recent.iter().any(|(_, d)| *d == digest) {
                self.drop_with(&mut out, exporter, Some(header.domain), Reason::Duplicate, None, now);
                return out;
            }
        }

        let parsed = {
            let view = View { stream: self.streams.get(&key), now_ms: now };
            parse_datagram(dg.payload, &view, &self.limits)
        };
        let parsed = match parsed {
            Ok(p) => p,
            Err(e) => {
                self.parse_failure(&mut out, exporter, header, e, now);
                return out;
            }
        };

        // A new endpoint can displace an old one only after its complete datagram
        // parsed. Until then the old streams, templates and gap counters stay intact.
        if let Some((victim, state)) = replacement {
            self.evict_exporter(victim);
            self.exporters.insert(exporter, state);
        }
        if !self.streams.contains_key(&key) && !self.admit_stream(key, now) {
            self.drop_with(&mut out, exporter, Some(header.domain), Reason::LimitExceeded, None, now);
            return out;
        }
        self.commit(key, &parsed, dg, digest, &mut out);
        out
    }

    fn parse_failure(&mut self, out: &mut Outcome, exporter: ExporterId, header: Header, e: ParseError, now: u64) {
        self.drop_with(out, exporter, Some(header.domain), e.kind.reason(), Some(e.offset), now);
    }

    /// Charge before decoding. Keep a fresh bucket in a free slot even on a parse
    /// error. If the table needs a replacement, hold just that candidate on the stack.
    fn charge_exporter(
        &mut self,
        exporter: ExporterId,
        now: u64,
    ) -> Result<Option<(ExporterId, ExporterState)>, Reason> {
        if let Some(e) = self.exporters.get_mut(&exporter) {
            e.last_seen_ms = now;
            if !e.bucket.take(now) {
                return Err(Reason::RateLimited);
            }
            return Ok(None);
        }
        let l = &self.limits;
        let mut state = ExporterState {
            bucket: Bucket::new(l.exporter_rate, l.exporter_burst, now),
            log: Bucket::new(l.log_rate.max(1), l.log_burst.max(1), now),
            streams: 0,
            last_seen_ms: now,
        };
        if !state.bucket.take(now) {
            return Err(Reason::RateLimited);
        }

        // A new port replaces the least recently seen port on the same address.
        // A new address at capacity can replace only an empty or quiet entry.
        // When the stream table is full, only a stream-holding entry can free a slot,
        // so empty entries must not shadow eligible stream-holding victims.
        let need_stream = self.streams.len() >= l.max_streams;
        let same_ip = self.exporters.keys().filter(|k| k.ip == exporter.ip).count();
        let victim = if same_ip >= l.max_ports_per_address {
            self.exporters
                .iter()
                .filter(|(k, e)| k.ip == exporter.ip && (!need_stream || e.streams > 0))
                .min_by_key(|(k, e)| (e.last_seen_ms, **k))
        } else if self.exporters.len() >= l.max_exporters {
            self.exporters
                .iter()
                .filter(|(_, e)| {
                    if need_stream {
                        e.streams > 0 && now.saturating_sub(e.last_seen_ms) >= EXPORTER_QUIET_MS
                    } else {
                        e.streams == 0 || now.saturating_sub(e.last_seen_ms) >= EXPORTER_QUIET_MS
                    }
                })
                .min_by_key(|(k, e)| (e.last_seen_ms, **k))
        } else {
            self.exporters.insert(exporter, state);
            return Ok(None);
        };
        let (id, _) = victim.ok_or(Reason::LimitExceeded)?;
        Ok(Some((*id, state)))
    }

    /// Retire a committed exporter and account for all its pending gap units.
    fn evict_exporter(&mut self, victim: ExporterId) {
        self.exporters.remove(&victim);
        let keys: Vec<StreamKey> = self.streams.keys().filter(|k| k.exporter == victim).copied().collect();
        for key in keys {
            if let Some(s) = self.streams.remove(&key) {
                self.stats.unresolved_units = self.stats.unresolved_units.saturating_add(s.seq.pending_units());
                self.stats.bump(Reason::StreamEvicted);
            }
        }
        self.stats.exporters_evicted = self.stats.exporters_evicted.saturating_add(1);
    }

    fn admit_stream(&mut self, key: StreamKey, now: u64) -> bool {
        if self.streams.len() >= self.limits.max_streams {
            return false;
        }
        let Some(exp) = self.exporters.get_mut(&key.exporter) else { return false };
        if exp.streams >= self.limits.max_domains_per_exporter {
            return false;
        }
        exp.streams += 1;
        let epoch = self.next_epoch;
        self.next_epoch = self.next_epoch.saturating_add(1);
        self.streams.insert(
            key,
            StreamState {
                epoch,
                templates: HashMap::new(),
                sampling: SamplingCache::default(),
                seq: SequenceTracker::default(),
                recent: VecDeque::new(),
                last_seen_ms: now,
            },
        );
        self.stats.streams_created = self.stats.streams_created.saturating_add(1);
        true
    }

    fn commit(&mut self, key: StreamKey, parsed: &Parsed, dg: &Datagram<'_>, digest: Sha256Hex, out: &mut Outcome) {
        let now = dg.mono_ms;
        let exporter = key.exporter;
        let domain = Some(key.domain);
        let mut totals = self.totals();
        let limits = &self.limits;
        let stats = &mut self.stats;
        let Some(stream) = self.streams.get_mut(&key) else { return };
        let ev = |kind| Event { exporter, domain, kind };
        stream.last_seen_ms = now;

        // 1. Expire templates and sampling whose deadline has passed.
        let prior_sampling = stream.sampling.len();
        for id in expire_templates(stream, now, &mut totals) {
            stats.bump(Reason::TemplateExpired);
            push_event(&mut out.events, ev(EventKind::TemplateExpired { id }));
        }
        stream.sampling.expire(now);

        // 2. Commit staged templates (the datagram is structurally valid).
        let lifetime_ms = limits.template_lifetime_secs.saturating_mul(1000);
        for t in &parsed.staged {
            let cost = t.cost();
            match stream.templates.get_mut(&t.id) {
                Some(stored) if stored.tpl.same_layout(t) => {
                    stored.deadline_ms = now.saturating_add(lifetime_ms);
                    stats.templates_refreshed = stats.templates_refreshed.saturating_add(1);
                }
                Some(stored) => {
                    let old = stored.tpl.cost();
                    if totals.template_bytes.saturating_sub(old).saturating_add(cost) > limits.max_template_bytes {
                        stats.bump(Reason::LimitExceeded);
                        push_event(&mut out.events, ev(EventKind::TemplateRejected { id: t.id }));
                        continue;
                    }
                    totals.template_bytes = totals.template_bytes.saturating_sub(old).saturating_add(cost);
                    stored.tpl = t.clone();
                    stored.generation = stored.generation.saturating_add(1);
                    stored.deadline_ms = now.saturating_add(lifetime_ms);
                    let generation = stored.generation;
                    stream.sampling.remove_template(t.id);
                    stats.bump(Reason::TemplateChanged);
                    push_event(&mut out.events, ev(EventKind::TemplateChanged { id: t.id, generation }));
                }
                None => {
                    if stream.templates.len() >= limits.max_templates_per_stream
                        || totals.templates >= limits.max_templates_global
                        || totals.template_bytes.saturating_add(cost) > limits.max_template_bytes
                    {
                        stats.bump(Reason::LimitExceeded);
                        push_event(&mut out.events, ev(EventKind::TemplateRejected { id: t.id }));
                        continue;
                    }
                    totals.templates += 1;
                    totals.template_bytes = totals.template_bytes.saturating_add(cost);
                    stream.templates.insert(
                        t.id,
                        Stored { tpl: t.clone(), generation: 1, deadline_ms: now.saturating_add(lifetime_ms) },
                    );
                    stats.templates_installed = stats.templates_installed.saturating_add(1);
                    push_event(&mut out.events, ev(EventKind::TemplateInstalled { id: t.id }));
                }
            }
        }
        if parsed.withdrawals_ignored > 0 {
            stats.add(Reason::TemplateWithdrawalIgnored, u64::from(parsed.withdrawals_ignored));
        }
        if parsed.unsupported_sets > 0 {
            stats.add(Reason::UnsupportedSet, u64::from(parsed.unsupported_sets));
        }
        if parsed.unknown_template_sets > 0 {
            stats.add(Reason::UnknownTemplate, u64::from(parsed.unknown_template_sets));
        }
        if parsed.count_mismatch {
            stats.bump(Reason::CountMismatch);
        }

        // 3. Sequence accounting.
        let seq_before = stream.seq.stats();
        let newly = stream.seq.expire(now, limits);
        if newly > 0 {
            push_event(&mut out.events, ev(EventKind::SuspectedMissing { units: newly }));
        }
        let units = match key.version {
            Version::NetflowV9 => Units::Known(1),
            Version::Ipfix if parsed.unknown_template_sets > 0 => Units::Unknown,
            Version::Ipfix => Units::Known(parsed.data_records),
        };
        let seq_ev = stream.seq.observe(parsed.header.sequence, units, now, limits);
        let seq_after = stream.seq.stats();
        stats.suspected_missing = stats.suspected_missing.saturating_add(seq_after.suspected_missing.saturating_sub(seq_before.suspected_missing));
        stats.unresolved_units = stats.unresolved_units.saturating_add(seq_after.unresolved_units.saturating_sub(seq_before.unresolved_units));
        match seq_ev {
            SeqEvent::Continuous | SeqEvent::Baseline => {}
            SeqEvent::Uncertain(UncertainWhy::Settling) => {
                push_event(&mut out.events, ev(EventKind::Sequence(seq_ev)));
            }
            SeqEvent::Uncertain(_) => {
                stats.bump(Reason::SequenceUncertain);
                push_event(&mut out.events, ev(EventKind::Sequence(seq_ev)));
            }
            _ => push_event(&mut out.events, ev(EventKind::Sequence(seq_ev))),
        }

        // 4. Return all slots freed by template expiry, layout changes or sampling TTL
        // before admitting new descriptors from this same datagram.
        let released = prior_sampling.saturating_sub(stream.sampling.len());
        totals.sampling = totals.sampling.saturating_sub(released);
        let mut first_compat: Option<(u32, u16)> = None;
        for (tid, o) in &parsed.options {
            stats.options_records = stats.options_records.saturating_add(1);
            if o.invalid {
                stats.bump(Reason::MappingError);
                continue;
            }
            if first_compat.is_none() {
                first_compat = sampling::compat_rate(o);
            }
            store_sampling(stream, &mut totals, limits, stats, key, *tid, o, now);
        }
        let ttl_ms = limits.sampling_ttl_secs.saturating_mul(1000);
        if let Some((rate, ie)) = first_compat {
            stream.sampling.set_compat(rate, ie, now.saturating_add(ttl_ms));
        }
        let (compat_rate, compat_ie) = match first_compat.or_else(|| stream.sampling.compat(now)) {
            Some((r, ie)) => (r, Some(ie)),
            None => (0, None),
        };

        // 5. Traffic records.
        let tctx = TimeCtx {
            export_secs: parsed.header.export_secs,
            uptime_ms: parsed.header.uptime_ms,
            max_age_secs: limits.max_flow_age_secs,
        };
        let mut withheld = [0u32; 3]; // mapping, incomplete, family
        let mut time_fallbacks = 0u32;
        let mut sampling_unknown = 0u32;
        let (mut no_bytes, mut no_packets, mut no_dir, mut bad_dir) = (0u64, 0u64, 0u64, 0u64);
        for d in &parsed.flows {
            if d.invalid {
                withheld[0] += 1;
                continue;
            }
            let (Some(src), Some(dst)) = (d.src, d.dst) else {
                withheld[1] += 1;
                continue;
            };
            if src.is_ipv4() != dst.is_ipv4() {
                withheld[2] += 1;
                continue;
            }
            let (start_ns, end_ns, time_quality) = derive_times(d.start, d.end, &tctx);
            if time_quality == TimeQuality::Fallback {
                time_fallbacks += 1;
            }
            let scoped = stream.sampling.lookup(d.in_if, d.out_if, now);
            if compat_ie.is_none() && scoped == ScopedRate::None {
                sampling_unknown += 1;
            }
            let byte_count = if d.bytes_seen { Counter::Measured(d.bytes) } else { Counter::Unavailable };
            let packet_count = if d.packets_seen { Counter::Measured(d.packets) } else { Counter::Unavailable };
            let direction = d.direction.unwrap_or(FlowDirection::Missing);
            no_bytes += u64::from(!byte_count.is_available());
            no_packets += u64::from(!packet_count.is_available());
            no_dir += u64::from(direction == FlowDirection::Missing);
            bad_dir += u64::from(direction == FlowDirection::Invalid);
            out.records.push(FlowRecord {
                exporter,
                version: key.version,
                observation_domain_id: key.domain,
                sequence_num: parsed.header.sequence,
                src_addr: src,
                dst_addr: dst,
                src_port: d.src_port,
                dst_port: d.dst_port,
                proto: d.proto,
                bytes: d.bytes,
                packets: d.packets,
                byte_count,
                packet_count,
                direction,
                src_mac: d.src_mac.unwrap_or([0; 6]),
                dst_mac: d.dst_mac.unwrap_or([0; 6]),
                in_if: d.in_if,
                out_if: d.out_if,
                tcp_flags: d.tcp_flags,
                start_ns,
                end_ns,
                time_quality,
                received_ns: dg.wall_ns,
                sampling: SamplingMeta { compat_rate, compat_ie, scoped },
            });
        }
        for (n, reason) in withheld.iter().zip([Reason::MappingError, Reason::IncompleteRecord, Reason::FamilyConflict]) {
            if *n > 0 {
                stats.add(reason, u64::from(*n));
                push_event(&mut out.events, ev(EventKind::Quality { reason, count: *n }));
            }
        }
        if time_fallbacks > 0 {
            stats.add(Reason::TimeUncertain, u64::from(time_fallbacks));
        }
        if sampling_unknown > 0 {
            stats.add(Reason::SamplingUnknown, u64::from(sampling_unknown));
        }
        stats.bytes_unavailable = stats.bytes_unavailable.saturating_add(no_bytes);
        stats.packets_unavailable = stats.packets_unavailable.saturating_add(no_packets);
        stats.direction_missing = stats.direction_missing.saturating_add(no_dir);
        stats.direction_invalid = stats.direction_invalid.saturating_add(bad_dir);

        // 6. Remember the fingerprint for duplicate suppression.
        stream.recent.push_back((now, digest));
        while stream.recent.len() > limits.recent_messages {
            stream.recent.pop_front();
        }
        stats.accepted = stats.accepted.saturating_add(1);
        stats.records = stats.records.saturating_add(out.records.len() as u64);
    }

    /// Periodic maintenance: template and sampling expiry, gap timeouts, idle stream and exporter
    /// eviction. Call it from the receive loop at least once a second.
    pub fn tick(&mut self, now_ms: u64) -> Vec<Event> {
        let mut events = Vec::new();
        let mut evict = Vec::new();
        let idle_ms = self.limits.stream_idle_secs.saturating_mul(1000);
        let mut totals = Totals::default();
        for (key, s) in self.streams.iter_mut() {
            let exporter = key.exporter;
            let domain = Some(key.domain);
            if now_ms.saturating_sub(s.last_seen_ms) >= idle_ms {
                self.stats.unresolved_units = self.stats.unresolved_units.saturating_add(s.seq.pending_units());
                evict.push(*key);
                continue;
            }
            for id in expire_templates(s, now_ms, &mut totals) {
                self.stats.bump(Reason::TemplateExpired);
                push_event(&mut events, Event { exporter, domain, kind: EventKind::TemplateExpired { id } });
            }
            s.sampling.expire(now_ms);
            let newly = s.seq.expire(now_ms, &self.limits);
            self.stats.suspected_missing = self.stats.suspected_missing.saturating_add(newly);
            if newly > 0 {
                push_event(&mut events, Event { exporter, domain, kind: EventKind::SuspectedMissing { units: newly } });
            }
        }
        for key in evict {
            if self.streams.remove(&key).is_some() {
                if let Some(e) = self.exporters.get_mut(&key.exporter) {
                    e.streams = e.streams.saturating_sub(1);
                }
                self.stats.bump(Reason::StreamEvicted);
                push_event(
                    &mut events,
                    Event { exporter: key.exporter, domain: Some(key.domain), kind: EventKind::StreamEvicted },
                );
            }
        }
        self.exporters.retain(|_, e| e.streams > 0 || now_ms.saturating_sub(e.last_seen_ms) < idle_ms);
        events
    }

    /// A datagram from `peer` was dropped before parsing (in-process queue full). Every stream of
    /// that exporter becomes sequence-uncertain.
    pub fn note_queue_drop(&mut self, peer: SocketAddr, count: u64) {
        self.stats.add(Reason::QueueDrop, count);
        let exporter = ExporterId::from_socket(peer);
        for (k, s) in self.streams.iter_mut() {
            if k.exporter == exporter {
                let before = s.seq.stats().unresolved_units;
                s.seq.mark_uncertain_local_drop();
                self.stats.unresolved_units = self.stats.unresolved_units.saturating_add(s.seq.stats().unresolved_units.saturating_sub(before));
            }
        }
    }

    /// The kernel reported dropped datagrams without attribution: every stream is uncertain.
    pub fn note_socket_drop(&mut self, count: u64) {
        self.stats.add(Reason::SocketDrop, count);
        for s in self.streams.values_mut() {
            let before = s.seq.stats().unresolved_units;
            s.seq.mark_uncertain_local_drop();
            self.stats.unresolved_units = self.stats.unresolved_units.saturating_add(s.seq.stats().unresolved_units.saturating_sub(before));
        }
    }

    /// An output failure; independent of received sequence continuity.
    pub fn note_output_failure(&mut self, count: u64) {
        self.stats.add(Reason::OutputFailed, count);
    }
}

fn expire_templates(s: &mut StreamState, now_ms: u64, totals: &mut Totals) -> Vec<u16> {
    let ids: Vec<u16> = s.templates.iter().filter(|(_, st)| st.deadline_ms <= now_ms).map(|(id, _)| *id).collect();
    for id in &ids {
        if let Some(st) = s.templates.remove(id) {
            totals.templates = totals.templates.saturating_sub(1);
            totals.template_bytes = totals.template_bytes.saturating_sub(st.tpl.cost());
        }
        s.sampling.remove_template(*id);
    }
    ids
}

#[allow(clippy::too_many_arguments)]
fn store_sampling(
    stream: &mut StreamState,
    totals: &mut Totals,
    limits: &Limits,
    stats: &mut Stats,
    key: StreamKey,
    tid: u16,
    o: &OptionsDraft,
    now: u64,
) {
    match sampling::resolve_scope(key.version, key.domain, &o.scopes) {
        ScopeResolution::Resolved(scope) => {
            let interval = sampling::scoped_interval(o);
            if interval.is_none() && o.s305.is_none() && o.s306.is_none() {
                return;
            }
            let entry = Entry {
                tpl_id: tid,
                scope,
                interval,
                selected: o.s305,
                space: o.s306,
                deadline_ms: now.saturating_add(limits.sampling_ttl_secs.saturating_mul(1000)),
            };
            let had = stream.sampling.len();
            // Every descriptor costs ENTRY_COST. A single count covers both global limits.
            let room = totals.sampling < limits.max_sampling_global
                && totals.sampling < limits.max_sampling_bytes / ENTRY_COST;
            let cap = if room { limits.max_sampling_per_stream } else { had };
            if stream.sampling.upsert(entry, cap) {
                if stream.sampling.len() > had {
                    totals.sampling += 1;
                }
            } else {
                stats.bump(Reason::LimitExceeded);
            }
        }
        ScopeResolution::Foreign | ScopeResolution::Unresolved => stats.bump(Reason::ScopeUnresolved),
    }
}

fn derive_times(
    start: Option<crate::decode::RawTime>,
    end: Option<crate::decode::RawTime>,
    ctx: &TimeCtx,
) -> (u64, u64, TimeQuality) {
    let export = ctx.export_ns();
    if start.is_none() && end.is_none() {
        return (export, export, TimeQuality::ExportTime);
    }
    let conv = |t: Option<crate::decode::RawTime>| t.map(|r| timeconv::convert(r.enc, r.value, ctx));
    let (s, e) = (conv(start), conv(end));
    if matches!(s, Some(None)) || matches!(e, Some(None)) {
        return (export, export, TimeQuality::Fallback);
    }
    let (s, e) = (s.flatten(), e.flatten());
    let (s, e) = match (s, e) {
        (Some(s), Some(e)) => (s, e),
        (Some(s), None) => (s, s),
        (None, Some(e)) => (e, e),
        (None, None) => return (export, export, TimeQuality::ExportTime),
    };
    if s > e {
        return (export, export, TimeQuality::Fallback);
    }
    (s, e, TimeQuality::Exporter)
}
